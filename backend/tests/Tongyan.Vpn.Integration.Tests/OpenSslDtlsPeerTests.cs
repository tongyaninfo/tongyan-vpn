using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Xunit;
using static Tongyan.Vpn.Daemon.Service.impl.OpenSslDtlsNative;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class OpenSslDtlsPeerTests
{
    [Fact]
    public void UnavailableNativeAbiDisablesTheOptionalTransport()
    {
        Assert.False(OpenSslDtlsPeer.ProbeAvailability(() => throw new DllNotFoundException()));
        Assert.False(OpenSslDtlsPeer.ProbeAvailability(() => throw new EntryPointNotFoundException()));
        Assert.False(OpenSslDtlsPeer.ProbeAvailability(() => throw new BadImageFormatException()));
        Assert.Null(OpenSslDtlsPeer.TryCreate(new byte[31], new byte[48]));
        Assert.Null(OpenSslDtlsPeer.TryCreate(new byte[32], new byte[47]));
        Assert.Null(OpenSslDtlsPeer.TryCreate(new byte[32], new byte[48], 65535));
    }

    [NativeDtlsFact]
    public void BoundSessionTransfersBothDirectionsAndRejectsAlteredAndReplayedRecords()
    {
        byte[] id = RandomNumberGenerator.GetBytes(32), secret = RandomNumberGenerator.GetBytes(48);
        using var server = OpenSslDtlsPeer.TryCreate(id, secret)!;
        using var client = new Client(id, secret);
        CryptographicOperations.ZeroMemory(secret);
        Assert.NotNull(server);
        byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize], received = new byte[wire.Length];
        Assert.False(server.IsAuthenticated);
        Assert.Equal(DtlsIoResult.Failed, server.WritePlaintext([0, 1]));
        Assert.Equal(DtlsIoResult.WantRead, server.Handshake());
        Assert.Equal(DtlsIoResult.Success, server.HandleTimeout());
        Assert.True(Connect(server, client, wire));
        Assert.True(server.IsAuthenticated);
        Assert.False(server.IsFailed);
        Assert.Equal(1, SSL_session_reused(client.Ssl));

        foreach (byte type in new byte[] { 0, 3, 4, 7 })
        {
            byte[] packet = RandomNumberGenerator.GetBytes(type == 0 ? 1401 : type == 7 ? 1 : 12);
            packet[0] = type;
            Assert.Equal(packet.Length, SSL_write(client.Ssl, in packet[0], packet.Length));
            int size = BIO_read(client.Wire, ref wire[0], wire.Length);
            Assert.True(size > packet.Length);
            wire[size - 1] ^= 1;
            Assert.True(server.Feed(wire.AsSpan(0, size)));
            Assert.Equal(DtlsIoResult.WantRead, server.ReadPlaintext(received, out int count));
            Assert.Equal(0, count);
            wire[size - 1] ^= 1;
            Assert.True(server.Feed(wire.AsSpan(0, size)));
            Assert.Equal(DtlsIoResult.Success, server.ReadPlaintext(received, out count));
            Assert.Equal(packet, received[..count]);
            Assert.True(server.Feed(wire.AsSpan(0, size)));
            Assert.Equal(DtlsIoResult.WantRead, server.ReadPlaintext(received, out count));
            Assert.Equal(0, count);

            Assert.Equal(DtlsIoResult.Success, server.WritePlaintext(packet));
            Assert.Equal(DtlsIoResult.Success, server.DrainCiphertext(wire, out size));
            Assert.Equal(size, BIO_write(client.Wire, in wire[0], size));
            Assert.Equal(packet.Length, SSL_read(client.Ssl, ref received[0], received.Length));
            Assert.Equal(packet, received[..packet.Length]);
            Assert.Equal(DtlsIoResult.WantRead, server.DrainCiphertext(wire, out size));
        }
        Assert.Equal(DtlsIoResult.Failed, server.WritePlaintext(new byte[OpenSslDtlsPeer.MaxDatagramSize + 1]));
        Assert.False(server.Feed(new byte[OpenSslDtlsPeer.MaxDatagramSize + 1]));
        server.Dispose();
        Assert.False(server.Feed([1]));
        Assert.Equal(DtlsIoResult.Failed, server.Handshake());
    }

    [NativeDtlsFact]
    public void UndrainedCiphertextAppliesBackpressureAndRetryDeliversExactlyOnce()
    {
        byte[] id = RandomNumberGenerator.GetBytes(32), secret = RandomNumberGenerator.GetBytes(48);
        using var server = OpenSslDtlsPeer.TryCreate(id, secret)!;
        using var client = new Client(id, secret);
        CryptographicOperations.ZeroMemory(secret);
        byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize], plain = new byte[wire.Length];
        Assert.True(Connect(server, client, wire));
        byte[] data = new byte[1401];
        int accepted = 0;
        for (; accepted < 100; accepted++)
        {
            data[1] = (byte)accepted;
            var outcome = server.WritePlaintext(data);
            if (outcome == DtlsIoResult.WantWrite) break;
            Assert.Equal(DtlsIoResult.Success, outcome);
        }
        Assert.InRange(accepted, 1, 99);
        int received = 0;
        void Drain()
        {
            while (server.DrainCiphertext(wire, out int size) == DtlsIoResult.Success)
            {
                Assert.Equal(size, BIO_write(client.Wire, in wire[0], size));
                Assert.Equal(data.Length, SSL_read(client.Ssl, ref plain[0], plain.Length));
                Assert.Equal((byte)received++, plain[1]);
            }
        }
        Drain();
        Assert.Equal(accepted, received);
        // managed 缓冲可能已移动，内容及长度与未完成的 SSL_write 保持一致。
        Assert.Equal(DtlsIoResult.Success, server.WritePlaintext(data.AsSpan().ToArray()));
        Drain();
        Assert.Equal(accepted + 1, received);
    }

    [NativeDtlsFact]
    public void DrainingLastDatagramResumesWritesWithoutLosingBackpressureWhenModesChange()
    {
        byte[] id = RandomNumberGenerator.GetBytes(32), secret = RandomNumberGenerator.GetBytes(48);
        using var server = OpenSslDtlsPeer.TryCreate(id, secret)!;
        using var client = new Client(id, secret);
        CryptographicOperations.ZeroMemory(secret);
        byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize], plain = new byte[wire.Length];
        Assert.True(Connect(server, client, wire));

        byte[] first = [0, 1], second = [0, 2], third = [3, 3], fourth = [0, 4];
        Assert.Equal(DtlsIoResult.Success, server.WritePlaintext(first));
        Assert.Equal(DtlsIoResult.WantWrite, server.WritePlaintext(second));
        DrainOne(first, true);
        Assert.Equal(DtlsIoResult.Success, server.WritePlaintext(second));
        // 切回原档时再次要求排空确认，之后仍能在同一会话切到试验档。
        DrainOne(second, false);
        Assert.Equal(DtlsIoResult.WantWrite, server.WritePlaintext(third));
        Assert.Equal(DtlsIoResult.WantRead, server.DrainCiphertext(wire, out int empty));
        Assert.Equal(0, empty);
        Assert.Equal(DtlsIoResult.Success, server.WritePlaintext(third));
        DrainOne(third, true);
        Assert.Equal(DtlsIoResult.Success, server.WritePlaintext(fourth));
        DrainOne(fourth, true);
        Assert.Equal(DtlsIoResult.WantRead, server.DrainCiphertext(wire, out empty, true));
        Assert.Equal(0, empty);

        void DrainOne(byte[] expected, bool checkRemaining)
        {
            Assert.Equal(DtlsIoResult.Success, server.DrainCiphertext(wire, out int count, checkRemaining));
            Assert.Equal(count, BIO_write(client.Wire, in wire[0], count));
            Assert.Equal(expected.Length, SSL_read(client.Ssl, ref plain[0], plain.Length));
            Assert.Equal(expected, plain[..expected.Length]);
        }
    }

    [NativeDtlsFact]
    public void DatagramPairReportsNextDatagramSizeUntilTheLastIsDrained()
    {
        Assert.Equal(1, BIO_new_bio_dgram_pair(out nint a, 16 * 1024, out nint b, 16 * 1024));
        using var writer = new BioHandle(a);
        using var reader = new BioHandle(b);
        byte[] payload = new byte[64], destination = new byte[64];
        int[] sizes = [4, 17, 9];
        foreach (int size in sizes) Assert.Equal(size, BIO_write(writer, in payload[0], size));
        foreach (int size in sizes)
        {
            Assert.Equal((nuint)size, BIO_ctrl_pending(reader));
            Assert.Equal(size, BIO_read(reader, ref destination[0], destination.Length));
        }
        Assert.Equal((nuint)0, BIO_ctrl_pending(reader));
    }

    [NativeDtlsFact]
    public void ClientWithDifferentBindingCannotSendAuthenticatedApplicationData()
    {
        foreach (bool changeSecret in new[] { false, true })
        {
            byte[] id = RandomNumberGenerator.GetBytes(32), secret = RandomNumberGenerator.GetBytes(48);
            using var server = OpenSslDtlsPeer.TryCreate(id, secret)!;
            if (changeSecret) secret[0] ^= 1;
            else id[0] ^= 1;
            using var client = new Client(id, secret);
            CryptographicOperations.ZeroMemory(secret);
            byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize];
            Assert.False(Connect(server, client, wire));
            Assert.False(server.IsAuthenticated);
            Assert.Equal(DtlsIoResult.Failed, server.ReadPlaintext(wire, out int n));
            Assert.Equal(0, n);
        }
    }

    [NativeDtlsFact]
    public async Task QueuedCiphertextsPreserveAuthenticatedDataAndDpdOrder()
    {
        byte[] id = RandomNumberGenerator.GetBytes(32), secret = RandomNumberGenerator.GetBytes(48);
        using var server = OpenSslDtlsPeer.TryCreate(id, secret)!;
        using var client = new Client(id, secret);
        CryptographicOperations.ZeroMemory(secret);
        byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize], plain = new byte[wire.Length];
        Assert.True(Connect(server, client, wire));

        // 一个突发中混入篡改与重放报文，再接合法 DPD；处理者必须按序交付且继续使用同一 SSL。
        var packets = new List<byte[]>();
        var expected = new List<byte[]>();
        for (int i = 0; i < 12; i++)
        {
            byte[] record = [(byte)(i % 3 == 0 ? 3 : 0), (byte)i, 42];
            expected.Add(record);
            Assert.Equal(record.Length, SSL_write(client.Ssl, in record[0], record.Length));
            int count = BIO_read(client.Wire, ref wire[0], wire.Length);
            Assert.InRange(count, 1, wire.Length);
            if (i == 4)
            {
                var damaged = wire[..count];
                damaged[^1] ^= 1;
                packets.Add(damaged);
            }
            packets.Add(wire[..count]);
            if (i == 7) packets.Add(wire[..count]);
        }

        var actual = new List<byte[]>();
        var receiver = new DtlsDatagramReceiver();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        int index = 0;
        await receiver.RunAsync(new byte[wire.Length + 1], Receive, () => 0, (cipher, _) =>
        {
            Assert.True(server.Feed(cipher.Span));
            var result = server.ReadPlaintext(plain, out int count);
            if (result == DtlsIoResult.Success) actual.Add(plain[..count]);
            else Assert.Equal(DtlsIoResult.WantRead, result);
            return actual.Count != expected.Count;
        }, timeout.Token);
        Assert.Equal(0, receiver.FullDrops);
        Assert.Equal(expected.Count, actual.Count);
        for (int i = 0; i < expected.Count; i++) Assert.Equal(expected[i], actual[i]);

        async ValueTask<int> Receive(Memory<byte> destination, CancellationToken token)
        {
            if (index == packets.Count)
            {
                await Task.Delay(Timeout.Infinite, token);
                return 0;
            }
            byte[] packet = packets[index++];
            packet.CopyTo(destination);
            return packet.Length;
        }
    }

    private static bool Connect(OpenSslDtlsPeer server, Client client, byte[] wire)
    {
        bool clientReady = false;
        for (int i = 0; i < 16 && !server.IsFailed; i++)
        {
            if (!clientReady)
            {
                ERR_clear_error();
                int result = SSL_do_handshake(client.Ssl);
                if (result == 1) clientReady = true;
                else if (SSL_get_error(client.Ssl, result) is not (2 or 3)) return false;
            }
            int size;
            while ((size = BIO_read(client.Wire, ref wire[0], wire.Length)) > 0)
                Assert.True(server.Feed(wire.AsSpan(0, size)));
            server.Handshake();
            while (server.DrainCiphertext(wire, out size) == DtlsIoResult.Success)
                Assert.Equal(size, BIO_write(client.Wire, in wire[0], size));
            if (clientReady && server.IsAuthenticated) return true;
        }
        return false;
    }

    // 独立的 OpenSSL 客户端以标准接口发起恢复；双方之间只交换 DTLS 密文数据报。
    private sealed class Client : IDisposable
    {
        internal SslHandle Ssl { get; }
        internal BioHandle Wire { get; }
        internal Client(byte[] id, byte[] secret)
        {
            nint context = SSL_CTX_new(DTLS_client_method()), session = SSL_SESSION_new();
            Assert.NotEqual(0, context);
            Assert.NotEqual(0, session);
            try
            {
                Assert.NotEqual(0, SSL_CTX_ctrl(context, MinVersion, Dtls12, 0));
                Assert.NotEqual(0, SSL_CTX_ctrl(context, MaxVersion, Dtls12, 0));
                Assert.Equal(1, SSL_CTX_set_cipher_list(context, Suite));
                SSL_CTX_set_options(context, NoTicket | NoQueryMtu);
                Ssl = SSL_new(context);
                Assert.False(Ssl.IsInvalid);
                byte[] suiteId = [0xc0, 0x30];
                Assert.Equal(1, SSL_SESSION_set_protocol_version(session, Dtls12));
                Assert.Equal(1, SSL_SESSION_set_cipher(session, SSL_CIPHER_find(Ssl, in suiteId[0])));
                Assert.Equal(1, SSL_SESSION_set1_id(session, in id[0], (uint)id.Length));
                Assert.Equal(1, SSL_SESSION_set1_master_key(session, in secret[0], (nuint)secret.Length));
                Assert.Equal(1, SSL_set_session(Ssl, session));
                Assert.Equal(1, BIO_new_bio_dgram_pair(out nint local, 16 * 1024, out nint remote, 16 * 1024));
                Wire = new(remote);
                SSL_set_bio(Ssl, local, local);
                Assert.True(SSL_ctrl(Ssl, SetMtu, 1450, 0) > 0);
                SSL_set_connect_state(Ssl);
            }
            finally { SSL_SESSION_free(session); SSL_CTX_free(context); }
        }

        public void Dispose() { Ssl.Dispose(); Wire.Dispose(); }
        [DllImport(SslLibrary)] private static extern nint DTLS_client_method();
        [DllImport(SslLibrary)] private static extern int SSL_set_session(SslHandle ssl, nint session);
        [DllImport(SslLibrary)] private static extern void SSL_set_connect_state(SslHandle ssl);
    }

    private sealed class NativeDtlsFactAttribute : FactAttribute
    {
        static NativeDtlsFactAttribute()
        {
            // macOS 自检可显式指定测试用 OpenSSL 安装目录；生产 Daemon 始终使用系统 ABI 名称。
            string? directory = Environment.GetEnvironmentVariable("TONGYAN_TEST_OPENSSL3_LIBDIR");
            if (!OperatingSystem.IsMacOS() || directory == null || !Path.IsPathFullyQualified(directory)) return;
            nint Resolve(string name, Assembly assembly, DllImportSearchPath? paths)
            {
                string? dylib = name switch { SslLibrary => "libssl.3.dylib", CryptoLibrary => "libcrypto.3.dylib", _ => null };
                return dylib != null && NativeLibrary.TryLoad(Path.Combine(directory, dylib), out nint result) ? result : 0;
            }
            NativeLibrary.SetDllImportResolver(typeof(OpenSslDtlsPeer).Assembly, Resolve);
            NativeLibrary.SetDllImportResolver(typeof(OpenSslDtlsPeerTests).Assembly, Resolve);
        }
        public NativeDtlsFactAttribute()
        {
            if (!OpenSslDtlsPeer.IsSupported()) Skip = "OpenSSL 3.2+ datagram BIO unavailable.";
        }
    }
}
