using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Tongyan.Vpn.Api;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class CertificateRotationTests
{
    [Fact]
    public void PublicCertificateDetailsPreserveNameAttributesAndHashTheWholeSubjectPublicKeyInfo()
    {
        // 合成一个含多值 RDN、重复 OU 与标点的名称；SAN 有域名但主体没有 CN。
        var name = new AsnWriter(AsnEncodingRules.DER);
        void WriteAttribute(string oid, string value)
        {
            using (name.PushSequence())
            {
                name.WriteObjectIdentifier(oid);
                name.WriteCharacterString(UniversalTagNumber.UTF8String, value);
            }
        }
        using (name.PushSequence())
        {
            using (name.PushSetOf())
            {
                WriteAttribute("2.5.4.10", "研发 + 运维, Ltd.");
                WriteAttribute("2.5.4.11", "First");
            }
            using (name.PushSetOf()) WriteAttribute("2.5.4.11", "Second");
        }
        var issuer = new X500DistinguishedNameBuilder();
        issuer.AddCommonName("Test Issuing CA");
        issuer.AddOrganizationName("Test Issuer, Inc.");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName(name.Encode()), key, HashAlgorithmName.SHA256);
        var sans = new SubjectAlternativeNameBuilder();
        sans.AddDnsName("vpn.test");
        request.CertificateExtensions.Add(sans.Build());
        var start = new DateTimeOffset(2026, 11, 22, 11, 0, 0, TimeSpan.Zero);
        var end = start.AddDays(90).AddSeconds(-1);
        using var signer = RSA.Create(2048);
        using var leaf = request.Create(issuer.Build(), X509SignatureGenerator.CreateForRSA(signer, RSASignaturePadding.Pkcs1), start, end, [1]);
        Assert.False(leaf.HasPrivateKey);

        var info = ServerCertificateDetails.Read(leaf);
        Assert.Empty(info.Subject.CommonName);
        Assert.Equal(["研发 + 运维, Ltd."], info.Subject.Organization);
        Assert.Equal(["First", "Second"], info.Subject.OrganizationalUnit);
        Assert.Equal(["Test Issuing CA"], info.Issuer.CommonName);
        Assert.Equal(["Test Issuer, Inc."], info.Issuer.Organization);
        Assert.Empty(info.Issuer.OrganizationalUnit);
        Assert.Equal(start.UtcDateTime, info.NotBefore);
        Assert.Equal(end.UtcDateTime, info.NotAfter);
        Assert.Equal(DateTimeKind.Utc, info.NotBefore.Kind);
        Assert.Equal(DateTimeKind.Utc, info.NotAfter.Kind);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(leaf.RawData)), info.CertificateSha256);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())), info.PublicKeySha256);
    }

    // Kestrel 实际执行证书回调与 TLS 握手。测试传输始终指向临时 Unix 套接字，无需 TCP 监听或项目 TUN。
    private static HttpClient Connect(EndPoint socketPath, string fingerprint)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false, UseCookies = false,
            ConnectCallback = async (_, token) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try { await socket.ConnectAsync(socketPath, token); return new NetworkStream(socket, ownsSocket: true); }
                catch { socket.Dispose(); throw; }
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12,
                AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, cert, _, errors) => cert != null &&
                    cert.GetCertHashString(HashAlgorithmName.SHA256) == fingerprint &&
                    (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
            }
        };
        return new HttpClient(handler) { BaseAddress = new Uri("https://localhost/api/admin/v1/"), Timeout = TimeSpan.FromSeconds(10) };
    }

    [Fact]
    public async Task RotationChecksAdministratorRevisionAndPemThenActivatesNewHandshakes()
    {
        string directory = Directory.CreateTempSubdirectory("vpn-rotate-").FullName;
        var endpoint = new UnixDomainSocketEndPoint(Path.Combine(Path.GetTempPath(), "ty-" + Path.GetRandomFileName()));
        var store = new VpnStore(directory);
        store.Migrate();
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var initial = store.Setup(new SetupRequest("VPN", 1443, "operator", password, "localhost"));
        await using var app = VpnApplication.Build([], b =>
        {
            b.Configuration["Vpn:DataDirectory"] = directory;
            b.Services.Configure<SocketTransportOptions>(o => o.CreateBoundListenSocket =
                _ => SocketTransportOptions.CreateDefaultBoundListenSocket(endpoint));
        });
        await app.StartAsync();
        using var client = Connect(endpoint, initial.CertificateFingerprint);
        using var leaf = VpnStore.CreateSelfSigned("vpn.test");
        using var key = leaf.GetRSAPrivateKey()!;
        var fingerprint = leaf.GetCertHashString(HashAlgorithmName.SHA256);
        var change = new ServerCertificateRequest(leaf.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem(), 1, true);
        async Task<HttpStatusCode> Update(ServerCertificateRequest input)
        {
            using var response = await client.PutAsJsonAsync("settings/certificate", input);
            return response.StatusCode;
        }

        Assert.Equal(HttpStatusCode.Unauthorized, await Update(change));
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        login.EnsureSuccessStatusCode();
        var identity = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("data");
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        Assert.Equal(HttpStatusCode.Forbidden, await Update(change));
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        Assert.Equal(HttpStatusCode.BadRequest, await Update(change with { Confirmed = false }));
        // CN 和证书链中其他证书的 SAN 都不能替代叶证书自己的 SAN。
        var cnOnlyRequest = new CertificateRequest("CN=vpn.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cnOnly = cnOnlyRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
        Assert.Equal(HttpStatusCode.BadRequest, await Update(change with { CertificatePem = cnOnly.ExportCertificatePem() + "\n" + leaf.ExportCertificatePem() }));
        using var unrelatedKey = RSA.Create(2048);
        Assert.Equal(HttpStatusCode.BadRequest, await Update(change with { PrivateKeyPem = unrelatedKey.ExportPkcs8PrivateKeyPem() }));
        Assert.Equal(initial, store.GetSettings());
        async Task<JsonElement> ReadDetails()
        {
            var state = await client.GetFromJsonAsync<JsonElement>("settings");
            return state.GetProperty("data").GetProperty("certificateInfo");
        }
        var initialDetails = await ReadDetails();
        Assert.Equal(initial.CertificateFingerprint.ToLowerInvariant(), initialDetails.GetProperty("certificateSha256").GetString());
        Assert.Equal("localhost", initialDetails.GetProperty("subject").GetProperty("commonName")[0].GetString());
        Assert.False(File.Exists(Path.Combine(directory, "server-a.pfx")));
        // 在合成目录阻断最终改名，覆盖审计已写入事务、证书文件却无法发布的故障窗口。
        var obstruction = Directory.CreateDirectory(Path.Combine(directory, "server-a.pfx"));
        Assert.Equal(HttpStatusCode.InternalServerError, await Update(change));
        Assert.Equal(initial, store.GetSettings());
        Assert.DoesNotContain(store.ListAudit().Items, a => a.Action == "certificate.replace");
        Assert.Empty(Directory.EnumerateFiles(directory, "server-a.pfx.*.tmp"));
        obstruction.MoveTo(Path.Combine(directory, "unused-test-directory"));
        using (var stillOld = Connect(endpoint, initial.CertificateFingerprint))
            Assert.Equal(HttpStatusCode.OK, (await stillOld.GetAsync("setup/status")).StatusCode);

        using var response = await client.PutAsJsonAsync("settings/certificate", change);
        response.EnsureSuccessStatusCode();
        var output = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("PRIVATE KEY", output);
        Assert.DoesNotContain("BEGIN CERTIFICATE", output);
        using var json = JsonDocument.Parse(output);
        var data = json.RootElement.GetProperty("data");
        Assert.Equal("vpn.test", data.GetProperty("hostname").GetString());
        Assert.Equal(fingerprint, data.GetProperty("certificateFingerprint").GetString());
        Assert.Equal(2, data.GetProperty("revision").GetInt32());
        var details = data.GetProperty("certificateInfo");
        Assert.Equal(fingerprint.ToLowerInvariant(), details.GetProperty("certificateSha256").GetString());
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo())), details.GetProperty("publicKeySha256").GetString());
        Assert.Equal("vpn.test", details.GetProperty("subject").GetProperty("commonName")[0].GetString());
        Assert.Equal(details.GetRawText(), (await ReadDetails()).GetRawText());

        using var fresh = Connect(endpoint, fingerprint);
        Assert.Equal(HttpStatusCode.OK, (await fresh.GetAsync("setup/status")).StatusCode);
        using var persisted = new VpnStore(directory).LoadServerCertificate();
        Assert.Equal(fingerprint, persisted.GetCertHashString(HashAlgorithmName.SHA256));
        Assert.Equal(HttpStatusCode.Conflict, await Update(change));
        Assert.Equal(2, store.GetSettings()!.Revision);
        var audit = Assert.Single(store.ListAudit().Items, a => a.Action == "certificate.replace");
        Assert.Equal("operator", audit.Actor);
        Assert.Equal($"vpn.test SHA-256 {fingerprint}", audit.Target);

        // 两位编辑者打开同一修订，提交不同证书；先各自建立旧 TLS 连接，随后校验竞争胜者的实际握手。
        using var otherClient = Connect(endpoint, fingerprint);
        Assert.Equal(HttpStatusCode.OK, (await otherClient.GetAsync("setup/status")).StatusCode);
        foreach (var editor in new[] { fresh, otherClient })
        {
            editor.DefaultRequestHeaders.Add("Cookie", client.DefaultRequestHeaders.GetValues("Cookie"));
            editor.DefaultRequestHeaders.Add("X-CSRF-Token", client.DefaultRequestHeaders.GetValues("X-CSRF-Token"));
        }
        using var alternative = VpnStore.CreateSelfSigned("next.test");
        using var alternateKey = alternative.GetRSAPrivateKey()!;
        var first = change with { Revision = 2 };
        var second = change with { Revision = 2, CertificatePem = alternative.ExportCertificatePem(), PrivateKeyPem = alternateKey.ExportPkcs8PrivateKeyPem() };
        var requests = await Task.WhenAll(fresh.PutAsJsonAsync("settings/certificate", first), otherClient.PutAsJsonAsync("settings/certificate", second));
        Assert.Single(requests, r => r.StatusCode == HttpStatusCode.OK);
        Assert.Single(requests, r => r.StatusCode == HttpStatusCode.Conflict);
        var winner = requests[0].IsSuccessStatusCode ? fingerprint : alternative.GetCertHashString(HashAlgorithmName.SHA256);
        foreach (var reply in requests) reply.Dispose();
        using var third = Connect(endpoint, winner);
        Assert.Equal(HttpStatusCode.OK, (await third.GetAsync("setup/status")).StatusCode);
        Assert.Equal(winner, store.GetSettings()!.CertificateFingerprint);
        Assert.Equal(winner.ToLowerInvariant(), (await ReadDetails()).GetProperty("certificateSha256").GetString());
        Assert.Equal(3, store.GetSettings()!.Revision);
        Assert.Equal(2, store.ListAudit().Items.Count(a => a.Action == "certificate.replace"));

        // 老标签页继续能轮换，但请求中的旧地址和自由文本不会进入设置或审计。
        third.DefaultRequestHeaders.Add("Cookie", client.DefaultRequestHeaders.GetValues("Cookie"));
        third.DefaultRequestHeaders.Add("X-CSRF-Token", client.DefaultRequestHeaders.GetValues("X-CSRF-Token"));
        using var legacy = await third.PutAsJsonAsync("settings/certificate", new {
            change.CertificatePem, change.PrivateKeyPem, change.Confirmed, Revision = 3, Hostname = "wrong.test", Reason = "untrusted text"
        });
        legacy.EnsureSuccessStatusCode();
        Assert.Equal("vpn.test", store.GetSettings()!.Hostname);
        Assert.DoesNotContain(store.ListAudit().Items, a => a.Target.Contains("untrusted text") || a.Target.Contains("wrong.test"));
    }

    [Fact]
    public void RotationSelectsCoveredHostFromDnsIpAndWildcardSans()
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-cert-names-").FullName);
        store.Migrate();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var settings = store.Setup(new SetupRequest("VPN", 1443, "operator", password, "current.vpn.test"));
        var session = store.LoginAdmin("operator", password, "local")!;
        using var key = RSA.Create(2048);
        var keyPem = key.ExportPkcs8PrivateKeyPem();
        void Rotate(string expected, params string[] entries)
        {
            var request = new CertificateRequest("CN=unrelated.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            foreach (string name in entries)
            {
                if (IPAddress.TryParse(name, out var ip)) names.AddIpAddress(ip);
                else names.AddDnsName(name);
            }
            request.CertificateExtensions.Add(names.Build());
            using var leaf = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
            settings = store.ReplaceServerCertificate(new(leaf.ExportCertificatePem(), keyPem, settings.Revision, true), "operator", session.Cookie, out _);
            Assert.Equal(expected, settings.Hostname);
        }
        Rotate("current.vpn.test", "other.test", "*.vpn.test");
        Rotate("first.example.test", "192.0.2.1", "first.example.test", "second.example.test");
        Rotate("2001:db8::1", "2001:db8::1", "192.0.2.1");
        Rotate("2001:db8::1", "new.example.test", "2001:db8::1");
        Rotate("*.example.test", "*.example.test");
        Rotate("192.0.2.20", "192.0.2.20");
    }
}
