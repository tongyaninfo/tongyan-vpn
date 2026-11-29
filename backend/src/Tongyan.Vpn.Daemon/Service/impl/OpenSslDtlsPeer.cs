using System.Runtime.InteropServices;
using static Tongyan.Vpn.Daemon.Service.impl.OpenSslDtlsNative;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal enum DtlsIoResult { Success, WantRead, WantWrite, Failed }

// 一条已经过 CSTP 认证的会话独占一个上下文及有界数据报 BIO；所有方法（含 Dispose）由调用方串行驱动。
internal sealed class OpenSslDtlsPeer : IDisposable
{
    internal const int MaxDatagramSize = 2048;
    private const int BioCapacity = 16 * 1024;
    // DTLS 1.2 记录头 13 字节，AES-GCM 显式 nonce 8 字节，认证标签 16 字节。
    private const int RecordOverhead = 37;
    private readonly SslHandle ssl;
    private readonly BioHandle wire;
    private readonly int mtu;
    private bool applicationWritePending;
    internal bool IsAuthenticated { get; private set; }
    internal bool IsFailed { get; private set; }

    private OpenSslDtlsPeer(SslHandle ssl, BioHandle wire, int mtu)
    {
        this.ssl = ssl;
        this.wire = wire;
        this.mtu = mtu;
    }

    internal static bool IsSupported()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS()) return false;
        return ProbeAvailability(() => (OpenSSL_version_num() >> 28) == 3 &&
            OpenSSL_version_num() >= 0x30200000 && BIO_s_dgram_pair() != 0 && DTLS_server_method() != 0);
    }

    internal static bool ProbeAvailability(Func<bool> probe)
    {
        try { return probe(); }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        { return false; }
    }

    internal static OpenSslDtlsPeer? TryCreate(ReadOnlySpan<byte> sessionId, ReadOnlySpan<byte> masterSecret, int mtu = 1450)
    {
        if (sessionId.Length != 32 || masterSecret.Length != 48 || mtu is < 576 or > MaxDatagramSize || !IsSupported())
            return null;
        nint context = 0, session = 0, localBio = 0, wireBio = 0;
        SslHandle? ssl = null;
        try
        {
            ERR_clear_error();
            context = SSL_CTX_new(DTLS_server_method());
            if (context == 0 ||
                SSL_CTX_ctrl(context, MinVersion, Dtls12, 0) == 0 || SSL_CTX_ctrl(context, MaxVersion, Dtls12, 0) == 0 ||
                SSL_CTX_set_cipher_list(context, Suite) != 1) return null;

            // Cisco 的预置主密钥对应一次简化恢复。这里没有证书、完整握手回退或会话票据；
            // 原 TCP/TLS 上下文始终独立。Finished 验证并确认复用成功后才允许交付应用数据。
            SSL_CTX_set_options(context, NoExtendedMasterSecret | NoTicket | NoRenegotiation | NoCompression | NoQueryMtu);
            ssl = SSL_new(context);
            if (ssl.IsInvalid) return null;
            ReadOnlySpan<byte> suiteId = [0xc0, 0x30];
            nint cipher = SSL_CIPHER_find(ssl, in MemoryMarshal.GetReference(suiteId));
            session = SSL_SESSION_new();
            if (cipher == 0 || session == 0 ||
                SSL_SESSION_set_protocol_version(session, Dtls12) != 1 || SSL_SESSION_set_cipher(session, cipher) != 1 ||
                SSL_SESSION_set1_id(session, in MemoryMarshal.GetReference(sessionId), (uint)sessionId.Length) != 1 ||
                SSL_SESSION_set1_master_key(session, in MemoryMarshal.GetReference(masterSecret), (nuint)masterSecret.Length) != 1 ||
                SSL_CTX_add_session(context, session) != 1) return null;

            if (BIO_new_bio_dgram_pair(out localBio, BioCapacity, out wireBio, BioCapacity) != 1) return null;
            SSL_set_bio(ssl, localBio, localBio);
            localBio = 0;
            if (SSL_ctrl(ssl, SetMtu, mtu, 0) <= 0 || (SSL_ctrl(ssl, SetMode, MovingWriteBuffer, 0) & MovingWriteBuffer) == 0)
                return null;
            SSL_set_accept_state(ssl);
            var peer = new OpenSslDtlsPeer(ssl, new BioHandle(wireBio), mtu);
            ssl = null;
            wireBio = 0;
            return peer;
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        { return null; }
        finally
        {
            if (localBio != 0) BIO_free(localBio);
            if (wireBio != 0) BIO_free(wireBio);
            ssl?.Dispose();
            if (session != 0) SSL_SESSION_free(session);
            if (context != 0) SSL_CTX_free(context);
        }
    }

    internal bool Feed(ReadOnlySpan<byte> datagram) =>
        !IsFailed && !datagram.IsEmpty && datagram.Length <= MaxDatagramSize &&
        BIO_write(wire, in MemoryMarshal.GetReference(datagram), datagram.Length) == datagram.Length;

    internal DtlsIoResult Handshake()
    {
        if (IsFailed) return DtlsIoResult.Failed;
        if (IsAuthenticated) return DtlsIoResult.Success;
        ERR_clear_error();
        int result = SSL_do_handshake(ssl);
        if (result != 1) return Classify(result);
        if (SSL_session_reused(ssl) != 1) return Fail();
        IsAuthenticated = true;
        return DtlsIoResult.Success;
    }

    // 握手失包时由既有维护定时器驱动。该调用仅在 OpenSSL 的重传时限到期后生成数据报。
    internal DtlsIoResult HandleTimeout()
    {
        if (IsFailed) return DtlsIoResult.Failed;
        ERR_clear_error();
        return SSL_ctrl(ssl, HandleDtlsTimeout, 0, 0) < 0 ? Fail() : DtlsIoResult.Success;
    }

    internal DtlsIoResult ReadPlaintext(Span<byte> destination, out int bytes)
    {
        bytes = 0;
        if (!IsAuthenticated || IsFailed) return DtlsIoResult.Failed;
        if (destination.Length < MaxDatagramSize) throw new ArgumentException("DTLS receive buffer is too small.", nameof(destination));
        ERR_clear_error();
        int result = SSL_read(ssl, ref MemoryMarshal.GetReference(destination), destination.Length);
        if (result <= 0) return Classify(result);
        bytes = result;
        return DtlsIoResult.Success;
    }

    // 遇到 WANT_WRITE 要先排空密文，再以相同内容及长度重试；不保存调用方缓冲的引用。
    internal DtlsIoResult WritePlaintext(ReadOnlySpan<byte> data)
    {
        if (!IsAuthenticated || IsFailed || data.IsEmpty || data.Length > mtu - RecordOverhead) return DtlsIoResult.Failed;
        // 一个业务记录必须先排空再接纳下一个。某些版本的 DTLS BIO 容量耗尽会返回系统错误。
        if (applicationWritePending) return DtlsIoResult.WantWrite;
        ERR_clear_error();
        int result = SSL_write(ssl, in MemoryMarshal.GetReference(data), data.Length);
        if (result == data.Length)
        {
            applicationWritePending = true;
            return DtlsIoResult.Success;
        }
        return result <= 0 ? Classify(result) : Fail();
    }

    internal DtlsIoResult DrainCiphertext(Span<byte> destination, out int bytes, bool checkRemaining = false)
    {
        bytes = 0;
        if (IsFailed) return DtlsIoResult.Failed;
        if (destination.Length < MaxDatagramSize) throw new ArgumentException("DTLS send buffer is too small.", nameof(destination));
        int result = BIO_read(wire, ref MemoryMarshal.GetReference(destination), destination.Length);
        if (result <= 0)
        {
            if (BIO_test_flags(wire, BioShouldRetry) == 0) return Fail();
            applicationWritePending = false;
            return DtlsIoResult.WantRead;
        }
        bytes = result;
        // datagram pair 不能存放零长报。仅当末条密文已取走时放开下一次写入，仍有报文时保留背压。
        if (checkRemaining && applicationWritePending && BIO_ctrl_pending(wire) == 0)
            applicationWritePending = false;
        return DtlsIoResult.Success;
    }

    private DtlsIoResult Classify(int result) => SSL_get_error(ssl, result) switch
    {
        2 => DtlsIoResult.WantRead,
        3 => DtlsIoResult.WantWrite,
        _ => Fail()
    };

    private DtlsIoResult Fail()
    {
        IsAuthenticated = false;
        IsFailed = true;
        return DtlsIoResult.Failed;
    }

    public void Dispose()
    {
        Fail();
        ssl.Dispose();
        wire.Dispose();
    }
}
