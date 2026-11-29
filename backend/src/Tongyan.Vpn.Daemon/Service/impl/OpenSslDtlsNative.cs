using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Tongyan.Vpn.Daemon.Service.impl;

// OpenSSL 3 的公共 C ABI。只从运行环境加载，不随应用分发原生库。
internal static class OpenSslDtlsNative
{
    internal const string SslLibrary = "libssl.so.3";
    internal const string CryptoLibrary = "libcrypto.so.3";
    internal const int Dtls12 = 0xfefd;
    internal const string Suite = "ECDHE-RSA-AES256-GCM-SHA384";
    internal const int MinVersion = 123, MaxVersion = 124, SetMtu = 17, SetMode = 33, HandleDtlsTimeout = 74;
    internal const ulong NoExtendedMasterSecret = 1, NoQueryMtu = 1UL << 12, NoTicket = 1UL << 14,
        NoCompression = 1UL << 17, NoRenegotiation = 1UL << 30;
    internal const int MovingWriteBuffer = 2, BioShouldRetry = 8;

    internal sealed class SslHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SslHandle() : base(true) { }
        protected override bool ReleaseHandle() { SSL_free(handle); return true; }
    }

    internal sealed class BioHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        // 这个句柄只持有 BIO pair 面向 UDP 的一半。另一半由 SSL_set_bio 转交给 SSL。
        internal BioHandle(nint value) : base(true) => SetHandle(value);
        protected override bool ReleaseHandle() => BIO_free(handle) == 1;
    }

    [DllImport(CryptoLibrary)] internal static extern nuint OpenSSL_version_num();
    [DllImport(CryptoLibrary)] internal static extern nint BIO_s_dgram_pair();
    [DllImport(CryptoLibrary)] internal static extern void ERR_clear_error();
    [DllImport(CryptoLibrary)] internal static extern int BIO_new_bio_dgram_pair(out nint local, nuint localSize, out nint wire, nuint wireSize);
    [DllImport(CryptoLibrary)] internal static extern int BIO_free(nint bio);
    [DllImport(CryptoLibrary)] internal static extern int BIO_read(BioHandle bio, ref byte data, int size);
    [DllImport(CryptoLibrary)] internal static extern nuint BIO_ctrl_pending(BioHandle bio);
    [DllImport(CryptoLibrary)] internal static extern int BIO_write(BioHandle bio, in byte data, int size);
    [DllImport(CryptoLibrary)] internal static extern int BIO_test_flags(BioHandle bio, int flags);

    [DllImport(SslLibrary)] internal static extern nint DTLS_server_method();
    [DllImport(SslLibrary)] internal static extern nint SSL_CTX_new(nint method);
    [DllImport(SslLibrary)] internal static extern void SSL_CTX_free(nint ctx);
    [DllImport(SslLibrary)] internal static extern nint SSL_CTX_ctrl(nint ctx, int command, nint value, nint unused);
    [DllImport(SslLibrary)] internal static extern ulong SSL_CTX_set_options(nint ctx, ulong options);
    [DllImport(SslLibrary)] internal static extern int SSL_CTX_set_cipher_list(nint ctx, [MarshalAs(UnmanagedType.LPStr)] string list);
    [DllImport(SslLibrary)] internal static extern int SSL_CTX_add_session(nint ctx, nint session);
    [DllImport(SslLibrary)] internal static extern SslHandle SSL_new(nint ctx);
    [DllImport(SslLibrary)] private static extern void SSL_free(nint ssl);
    [DllImport(SslLibrary)] internal static extern nint SSL_ctrl(SslHandle ssl, int command, nint value, nint unused);
    [DllImport(SslLibrary)] internal static extern nint SSL_CIPHER_find(SslHandle ssl, in byte suite);
    [DllImport(SslLibrary)] internal static extern nint SSL_SESSION_new();
    [DllImport(SslLibrary)] internal static extern void SSL_SESSION_free(nint session);
    [DllImport(SslLibrary)] internal static extern int SSL_SESSION_set_protocol_version(nint session, int version);
    [DllImport(SslLibrary)] internal static extern int SSL_SESSION_set_cipher(nint session, nint cipher);
    [DllImport(SslLibrary)] internal static extern int SSL_SESSION_set1_id(nint session, in byte value, uint size);
    [DllImport(SslLibrary)] internal static extern int SSL_SESSION_set1_master_key(nint session, in byte value, nuint size);
    [DllImport(SslLibrary)] internal static extern void SSL_set_bio(SslHandle ssl, nint reader, nint writer);
    [DllImport(SslLibrary)] internal static extern void SSL_set_accept_state(SslHandle ssl);
    [DllImport(SslLibrary)] internal static extern int SSL_do_handshake(SslHandle ssl);
    [DllImport(SslLibrary)] internal static extern int SSL_session_reused(SslHandle ssl);
    [DllImport(SslLibrary)] internal static extern int SSL_get_error(SslHandle ssl, int result);
    [DllImport(SslLibrary)] internal static extern int SSL_read(SslHandle ssl, ref byte data, int size);
    [DllImport(SslLibrary)] internal static extern int SSL_write(SslHandle ssl, in byte data, int size);
}
