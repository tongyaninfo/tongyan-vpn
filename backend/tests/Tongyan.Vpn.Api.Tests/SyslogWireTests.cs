using System.Globalization;
using System.IO.Pipelines;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class SyslogWireTests
{
    [DllImport("libc", EntryPoint = "socketpair", SetLastError = true)]
    private static extern int SocketPair(int domain, int type, int protocol, [Out] int[] descriptors);

    [Fact]
    public async Task DatagramSendsOneCompleteMessagePerWrite()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS()) return;
        // 使用无地址的本地数据报套接字对，验证真实报文边界，无需监听端口或访问网络。
        var pair = new int[2];
        Assert.Equal(0, SocketPair(1, 2, 0, pair));
        using var writer = new Socket(new SafeSocketHandle((IntPtr)pair[0], ownsHandle: true));
        using var reader = new Socket(new SafeSocketHandle((IntPtr)pair[1], ownsHandle: true));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        foreach (var data in new[] { "first", "第二条" }.Select(Encoding.UTF8.GetBytes))
        {
            Assert.Equal("local-datagram", await SyslogConnection.SendDatagramAsync(writer, data, deadline.Token));
            byte[] received = new byte[1200];
            int count = await reader.ReceiveAsync(received, SocketFlags.None, deadline.Token);
            Assert.Equal(data, received[..count]);
        }
    }
    [Fact]
    public async Task AllPrioritiesHostLimitsAndBackToBackFramesPreserveBytes()
    {
        var fields = new Dictionary<string,string> { ["reasonCode"] = new('界', 1600) };
        var time = DateTimeOffset.Parse("2026-01-02T03:04:05.1234567Z", CultureInfo.InvariantCulture);
        var host = new string('a', 252) + "通研";
        Assert.NotEqual(SyslogMessage.Hostname(host), SyslogMessage.Hostname(host + "X"));
        Assert.Matches("^[A-Za-z0-9._-]{1,255}$", SyslogMessage.Hostname(host));
        await using var wire = new MemoryStream();
        for (int severity = 0; severity < 8; severity++)
        {
            var item = new SyslogEnvelope("1", time, "node", 10, new("vpn-auth", "vpn.login", severity, fields));
            var packet = SyslogMessage.Format(item, 1200, out bool truncated);
            Assert.True(truncated);
            var text = Encoding.UTF8.GetString(packet);
            Assert.StartsWith($"<{128+severity}>1 2026-01-02T03:04:05.123456Z tongyan-vpn-node vpn-auth 10 vpn.login - \uFEFF", text);
            using var json = JsonDocument.Parse(text.Split('\uFEFF')[1]);
            Assert.True(json.RootElement.GetProperty("truncated").GetBoolean());
            await SyslogConnection.WriteFrameAsync(wire, packet, default);
        }
        byte[] frames = wire.ToArray();
        int offset = 0;
        for (int severity = 0; severity < 8; severity++)
        {
            int space = Array.IndexOf(frames, (byte)' ', offset);
            int length = int.Parse(Encoding.ASCII.GetString(frames, offset, space - offset), CultureInfo.InvariantCulture);
            Assert.InRange(length, 1, 1200);
            Assert.StartsWith($"<{128+severity}>", Encoding.UTF8.GetString(frames, space + 1, length));
            offset = space + 1 + length;
        }
        Assert.Equal(frames.Length, offset);
    }

    [Theory]
    [InlineData("2 rsp 6 200 OK\n", null)]
    [InlineData("3 rsp 6 200 OK\n", "SYSLOG_RELP_INVALID")]
    [InlineData("2 rsp 6 500 NO\n", "SYSLOG_RELP_REJECTED")]
    [InlineData("2 rsp 99999999 ", "SYSLOG_RELP_INVALID")]
    public async Task RelpMatchesTransactionsAndReportsRejectedOrMissingAcknowledgements(string reply, string? failure)
    {
        const string negotiate = "200 OK\nrelp_version=0\ncommands=syslog";
        await using var input = new MemoryStream(Encoding.ASCII.GetBytes($"1 rsp {negotiate.Length} {negotiate}\n" + reply + "3 rsp 0\n"));
        await using var output = new MemoryStream();
        using var stream = new Duplex(input, output);
        var session = new RelpClientSession(stream);
        await session.OpenAsync(default);
        if (failure != null)
            Assert.Equal(failure, (await Assert.ThrowsAsync<DeliveryFault>(() => session.SendAsync([1, 2], default))).Code);
        else
        {
            Assert.Equal("200 OK", await session.SendAsync([1, 2], default));
            await session.CloseAsync(default);
            Assert.EndsWith("3 close 0\n", Encoding.ASCII.GetString(output.ToArray()));
        }
    }

    [Theory]
    [InlineData(true, false, false, false, true)]
    [InlineData(false, false, false, false, false)]
    [InlineData(true, true, false, false, false)]
    [InlineData(true, false, true, false, false)]
    [InlineData(false, true, true, true, true)]
    public async Task TlsValidatesChainNameAndExpiryInMemory(bool trust, bool wrongName, bool expired, bool ignore, bool success)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        using var key = RSA.Create(2048);
        var now = DateTimeOffset.UtcNow;
        var rootRequest = new CertificateRequest("CN=Syslog Test CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = rootRequest.CreateSelfSigned(now.AddDays(-4), now.AddDays(4));
        using var leafKey = RSA.Create(2048);
        var request = new CertificateRequest("CN=receiver.test", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder(); names.AddDnsName("receiver.test"); request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var certificate = request.Create(ca, now.AddDays(-2), expired ? now.AddDays(-1) : now.AddDays(1), RandomNumberGenerator.GetBytes(16));
        using var serverCert = certificate.CopyWithPrivateKey(leafKey);
        var toClient = new Pipe();
        var toServer = new Pipe();
        using var clientWire = new Duplex(toClient.Reader.AsStream(), toServer.Writer.AsStream());
        using var serverWire = new Duplex(toServer.Reader.AsStream(), toClient.Writer.AsStream());
        await using var client = new SslStream(clientWire);
        await using var server = new SslStream(serverWire);
        var options = SyslogConnection.TlsOptions(new(true, "tls", wrongName ? "other.test" : "receiver.test", 6514, ignore, 1));
        // 仅本次握手信任合成 CA，不修改主机的证书存储。
        options.CertificateChainPolicy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true };
        if (trust) options.CertificateChainPolicy.CustomTrustStore.Add(ca);
        var handshake = server.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = serverCert }, token);
        try
        {
            if (success)
            {
                await client.AuthenticateAsClientAsync(options, token);
                await handshake;
                Assert.True(client.IsEncrypted);
            }
            else await Assert.ThrowsAsync<AuthenticationException>(() => client.AuthenticateAsClientAsync(options, token));
        }
        finally
        {
            await deadline.CancelAsync();
            try { await handshake; } catch (Exception ex) when (!success && ex is IOException or OperationCanceledException or AuthenticationException) { }
        }
    }

    internal sealed class Duplex(Stream input, Stream output) : Stream
    {
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => output.Flush();
        public override Task FlushAsync(CancellationToken token) => output.FlushAsync(token);
        public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) => input.ReadAsync(buffer, token);
        public override void Write(byte[] buffer, int offset, int count) => output.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default) => output.WriteAsync(buffer, token);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) { output.Dispose(); input.Dispose(); } base.Dispose(disposing); }
    }
}
