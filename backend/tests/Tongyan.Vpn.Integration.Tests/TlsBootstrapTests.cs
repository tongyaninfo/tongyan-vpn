using System.IO.Pipelines;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.AspNetCore.TestHost;
using Tongyan.Vpn.Api;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class TlsBootstrapTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LoginReturnsPrivateConfigWithTheCertificatePresentedOverTls(bool aggregate)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        var forward = new Pipe();
        var reverse = new Pipe();
        using var clientTransport = new Duplex(forward.Writer.AsStream(), reverse.Reader.AsStream());
        using var serverTransport = new Duplex(reverse.Writer.AsStream(), forward.Reader.AsStream());
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=unit.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("unit.test");
        request.CertificateExtensions.Add(names.Build());
        using var leaf = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var cert = SslStreamCertificateContext.Create(leaf, null, offline: true);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var group = new GroupInfo("1", "group1", "192.0.2.0/29", [], [], [], 5, false, 1400, true, 1);
        var identity = new VpnIdentity("2", "tester", group);
        var endpoint = new VpnEndpoint(new("Test", 443, "unit.test", "", 1), () => [group.Name],
            (user, password, selected, _) => user == identity.Username && password == "synthetic" && selected == group.Name ? identity : null,
            (_, _) => null, null!, registry);
        var server = endpoint.ServeTlsAsync(serverTransport, "192.0.2.1", () => cert, token);

        // 合成证书仅在此内存连接中固定指纹；证书名不匹配仍拒绝。
        await using var client = new SslStream(clientTransport, false, (_, actual, _, errors) =>
            actual != null && actual.GetCertHashString(HashAlgorithmName.SHA256) == leaf.GetCertHashString(HashAlgorithmName.SHA256)
            && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0);
        await client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "unit.test",
            EnabledSslProtocols = SslProtocols.Tls12,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        }, token);
        Assert.True(client.IsAuthenticated && client.IsEncrypted);
        await client.WriteAsync("GET / HTTP/1.1\r\n\r\n"u8.ToArray(), token);
        using var reader = new BufferedStream(client);
        var (challenge, _) = await MemoryTunnelTests.ReadHttpAsync(reader, token);
        Assert.Equal("HTTP/1.1 200 OK", challenge[0]);

        string version = aggregate ? " aggregate-auth-version=\"2\"" : "";
        var body = $"<config-auth type=\"auth-reply\"{version}><group-select>group1</group-select><auth>" +
            "<username>tester</username><password>synthetic</password></auth></config-auth>";
        string negotiation = aggregate ? "X-Aggregate-Auth: 1\r\n" : "";
        string login = $"POST / HTTP/1.1\r\n{negotiation}Connection: close\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n\r\n{body}";
        await client.WriteAsync(Encoding.UTF8.GetBytes(login), token);
        var (headers, response) = await MemoryTunnelTests.ReadHttpAsync(reader, token);
        Assert.Equal("HTTP/1.1 200 OK", headers[0]);
        var complete = XElement.Parse(response);
        Assert.Equal("complete", (string?)complete.Attribute("type"));
        Assert.Equal("success", (string?)complete.Element("auth")?.Attribute("id"));
        Assert.Equal(aggregate, complete.Element("session-id") != null);
        Assert.False(string.IsNullOrEmpty(complete.Element("session-token")?.Value));
        // 现场客户端在成功响应缺少顶层 config 时中止；指纹必须取自客户端实际收到的证书。
        var config = Assert.Single(complete.Elements("config"));
        Assert.Equal("vpn", (string?)config.Attribute("client"));
        Assert.Equal("private", (string?)config.Attribute("type"));
        Assert.Equal(client.RemoteCertificate!.GetCertHashString(HashAlgorithmName.SHA1),
            config.Element("vpn-base-config")?.Element("server-cert-hash")?.Value);
        await server;
    }

    [Fact]
    public async Task UploadSwitchesTheNextVpnHandshakeWhileThePreviousConnectionStillServesTheHomePage()
    {
        const string host = "vpn.test";
        string directory = Directory.CreateTempSubdirectory("vpn-tls-rotate-").FullName;
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        await using var app = VpnApplication.Build([], builder =>
        {
            builder.Configuration["Vpn:DataDirectory"] = directory;
            builder.WebHost.UseTestServer();
        });
        await app.StartAsync();
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        using var setup = await http.PostAsJsonAsync("setup", new SetupRequest("Test portal", 1443, "owner", password, host));
        setup.EnsureSuccessStatusCode();
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("owner", password));
        login.EnsureSuccessStatusCode();
        var admin = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("data");
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", admin.GetProperty("csrfToken").GetString());

        // 数据面像独立进程一样只共享持久化目录。两次握手共用同一个运行中的端点。
        var store = new VpnStore(directory, workerId: 2);
        var original = store.GetSettings()!;
        var identity = new VpnTlsIdentity(store);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var endpoint = new VpnEndpoint(original, store.GetVpnGroups, store.AuthenticateVpn, store.ValidateVpnAccess, null!, registry);
        using var replacement = VpnStore.CreateSelfSigned(host);
        using var key = replacement.GetRSAPrivateKey()!;
        string expected = replacement.GetCertHashString(HashAlgorithmName.SHA256);
        Assert.NotEqual(original.CertificateFingerprint, expected);
        var change = new ServerCertificateRequest(replacement.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem(), original.Revision, true);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = deadline.Token;

        async Task Visit(string fingerprint, Func<Task>? beforeHandshake = null, Func<Task>? afterHandshake = null)
        {
            var forward = new Pipe();
            var reverse = new Pipe();
            using var serverTransport = new Duplex(reverse.Writer.AsStream(), forward.Reader.AsStream());
            var server = endpoint.ServeTlsAsync(serverTransport, "192.0.2.1", identity.ForHandshake, token);
            using var clientTransport = new Duplex(forward.Writer.AsStream(), reverse.Reader.AsStream());
            await using var client = new SslStream(clientTransport, false, (_, leaf, _, errors) =>
                leaf?.GetCertHashString(HashAlgorithmName.SHA256) == fingerprint &&
                (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None);
            if (beforeHandshake != null) await beforeHandshake();
            await client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host, EnabledSslProtocols = SslProtocols.Tls12, AllowTlsResume = false
            }, token);
            if (afterHandshake != null) await afterHandshake();
            await client.WriteAsync("GET / HTTP/1.1\r\nAccept: text/html\r\n\r\n"u8.ToArray(), token);
            using var reader = new BufferedStream(client);
            var (headers, body) = await MemoryTunnelTests.ReadHttpAsync(reader, token);
            Assert.Equal("HTTP/1.1 200 OK", headers[0]);
            Assert.Contains("Test portal", body);
            await server;
        }

        async Task Upload()
        {
            using var saved = await http.PutAsJsonAsync("settings/certificate", change, token);
            saved.EnsureSuccessStatusCode();
        }
        // 同域名续签：第二条连接已被接受，证书上传返回后才发 ClientHello。
        // 首条连接保持打开，待第二条握手拿到新证书后再通过旧连接读取首页。
        await Visit(original.CertificateFingerprint, afterHandshake: () => Visit(expected, beforeHandshake: Upload));
    }

    internal sealed class Duplex(Stream writer, Stream reader) : Stream
    {
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => writer.Flush();
        public override int Read(byte[] buffer, int offset, int count) => reader.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) => reader.ReadAsync(buffer, token);
        public override void Write(byte[] buffer, int offset, int count) => writer.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default) => writer.WriteAsync(buffer, token);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing) { writer.Dispose(); reader.Dispose(); }
            base.Dispose(disposing);
        }
    }
}
