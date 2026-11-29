using System.IO.Pipelines;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class VpnLandingPageTests
{
    private const string Title = "研发 <VPN> & 团队";
    private const string Group = "internal-group-for-test";
    private const string HtmlAccept = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n";

    [Theory]
    [InlineData("/", HtmlAccept)]
    [InlineData("/?lang=zh", HtmlAccept)]
    [InlineData("/", "Sec-Fetch-Mode: navigate\r\n")]
    [InlineData("/", "Sec-Fetch-Dest: document\r\n")]
    [InlineData("/", "Sec-Fetch-Mode: navigate\r\nAccept: */*\r\n")]
    [InlineData("/", "Accept: application/xml\r\nAccept: text/html\r\n")]
    public async Task BrowserNavigationReturnsPublicHtml(string target, string headers)
    {
        var (lines, html) = await ExchangeAsync(Endpoint(), "GET", target, headers);

        Assert.Equal("HTTP/1.1 200 OK", lines[0]);
        Assert.Contains("Content-Type: text/html; charset=utf-8", lines, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(lines, h => h.StartsWith("Set-Cookie:", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(Group, html);
        Assert.DoesNotContain("<VPN>", html);
        var tabTitle = Regex.Match(html, @"<title>([^<]+)</title>", RegexOptions.IgnoreCase);
        Assert.Contains(Title, WebUtility.HtmlDecode(tabTitle.Groups[1].Value));
        Assert.Contains(Title, WebUtility.HtmlDecode(Regex.Match(html, @"<h1\b[^>]*>(.*?)</h1>",
            RegexOptions.Singleline | RegexOptions.IgnoreCase).Groups[1].Value));
    }

    [Fact]
    public async Task BrowserReceivesAnEmbeddedBrandImageAllowedByTheContentSecurityPolicy()
    {
        var (headers, html) = await ExchangeAsync(Endpoint(), "GET", "/", HtmlAccept);
        var policy = Assert.Single(headers, h => h.StartsWith("Content-Security-Policy:", StringComparison.OrdinalIgnoreCase));
        var directives = policy[(policy.IndexOf(':') + 1)..].Split(';', StringSplitOptions.TrimEntries);
        Assert.Contains("img-src 'self' data:", directives);
        Assert.Contains("<link rel=\"icon\" href=\"/assets/brand/tyinfo-logo-transparent.png\" type=\"image/png\">", html);
        var script = Assert.Single(Regex.Matches(html, "<script>(.*?)</script>", RegexOptions.Singleline)).Groups[1].Value;
        var hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)));
        Assert.Contains($"script-src 'sha256-{hash}'", directives);

        var header = Regex.Match(html, @"<header\b[^>]*>(.*?)</header>", RegexOptions.Singleline).Groups[1].Value;
        var logo = Regex.Match(header, """<img\b[^>]*\bsrc="data:image/png;base64,([^"]+)"[^>]*>""");
        Assert.True(logo.Success);
        Assert.Contains("alt=\"通研技术\"", logo.Value);
        byte[] signature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
        Assert.True(Convert.FromBase64String(logo.Groups[1].Value).AsSpan().StartsWith(signature));
    }

    [Theory]
    [InlineData("通研 VPN", true)]
    [InlineData("通研VPN", true)]
    [InlineData("研发 <通研 VPN> & 测试", true)]
    [InlineData("研发 VPN 接入", false)]
    public async Task BrandColorsPreserveTheConfiguredTitle(string title, bool containsBrand)
    {
        var (_, html) = await ExchangeAsync(Endpoint(readPageTitle: () => title), "GET", "/", HtmlAccept);
        var heading = XElement.Parse(Regex.Match(html, """<h1\b[^>]*>.*?</h1>""", RegexOptions.Singleline).Value);
        var tab = XElement.Parse(Regex.Match(html, """<title>.*?</title>""", RegexOptions.Singleline).Value);
        Assert.Equal(title, tab.Value);
        Assert.Empty(tab.Elements());
        Assert.Equal(title, heading.Value);
        if (containsBrand)
        {
            var brand = Assert.Single(heading.Elements("span"));
            Assert.Equal("product-brand", (string?)brand.Attribute("class"));
            var acronym = Assert.Single(brand.Elements("span"));
            Assert.Equal("product-acronym", (string?)acronym.Attribute("class"));
            Assert.Equal("VPN", acronym.Value);
        }
        else Assert.Empty(heading.Elements());
    }

    [Fact]
    public async Task DownloadsUseCurrentEnabledFilesAndAlwaysIncludeTheIosGuide()
    {
        var current = ClientDownloadDefaults.Create();
        var endpoint = Endpoint(readClientDownloads: () => current);
        var (_, defaults) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        foreach (var entry in current.Items) Assert.Contains($"href=\"{entry.Url}\"", defaults);
        // 同系统的架构共用一个平台入口，禁用和空清单不留下无法下载的按钮。
        Assert.Single(Regex.Matches(defaults, "data-platform=\"windows\""));
        Assert.DoesNotContain("data-platform=\"linux\"", defaults);

        current = new(2, [
            new("windows", "arm64", "研发 <ARM>.msi", "https://example.test/Client.msi?a=1&b=2", true),
            new("linux", "any", "disabled.tgz", "https://example.test/disabled.tgz", false),
            new("linux", "any", "client.tgz", "https://example.test/client.tgz", true)
        ]);
        var (_, changed) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        var table = XElement.Parse(Regex.Match(changed, """<table id="client-list"[^>]*>.*?</table>""",
            RegexOptions.Singleline).Value);
        Assert.Equal(["适用平台", "下载安装包"], table.Element("thead")!.Descendants("th").Select(th => th.Value));
        Assert.Equal(["Windows ARM64", "Linux"], table.Element("tbody")!.Descendants("th").Select(th => th.Value));
        var link = table.Descendants("a").First();
        Assert.Equal("研发 <ARM>.msi", link.Value);
        Assert.Equal("https://example.test/Client.msi?a=1&b=2", (string?)link.Attribute("href"));
        Assert.DoesNotContain("disabled.tgz", changed);
        Assert.Contains("href=\"https://example.test/client.tgz\"", changed);
        Assert.Contains("data-platform=\"linux\"", changed);
        Assert.DoesNotContain("data-platform=\"macos\"", changed);
        Assert.DoesNotContain("CiscoSecureClientAnyConnect.apk", changed);
        Assert.Contains("Cisco Secure Client", changed);
        Assert.Contains("<noscript><a href=\"/assets/ios-app-store-guide.png\">", changed);

        current = new(3, []);
        var (_, empty) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        Assert.DoesNotContain("<table id=\"client-list\"", empty);
        Assert.DoesNotContain("data-platform=\"windows\"", empty);
        Assert.Contains("data-platform=\"ios\"", empty);
        Assert.Contains("当前未提供可直接下载的安装包。", empty);
        Assert.Contains("id=\"client-ios\"", empty);
    }

    [Theory]
    [InlineData("/assets/ios-app-store-guide.png", "image/png", "89504E470D0A1A0A")]
    [InlineData("/assets/download-portal.webp", "image/webp", "52494646")]
    [InlineData("/assets/brand/tyinfo-logo-transparent.png", "image/png", "89504E470D0A1A0A")]
    [InlineData("/favicon.ico", "image/x-icon", "00000100")]
    public async Task LandingImagesReturnTheirEmbeddedBytesWithTheCorrectType(string path, string type, string magicHex)
    {
        var (headers, bytes) = await DownloadResponseAsync(Endpoint(), "GET", path);
        var body = bytes.AsSpan();
        Assert.StartsWith("HTTP/1.1 200 OK", headers);
        Assert.Contains($"Content-Type: {type}\r\n", headers);
        Assert.Contains($"Content-Length: {body.Length}\r\n", headers);
        Assert.True(body.StartsWith(Convert.FromHexString(magicHex)));
        if (type == "image/webp") Assert.True(body[8..].StartsWith("WEBP"u8));
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("HEAD")]
    public async Task SharedFileCanBeDownloadedAnonymouslyByItsEncodedName(string method)
    {
        const string fileName = "客户端 +#% 1.msi";
        var encoded = Uri.EscapeDataString(fileName);
        var package = new byte[150_000];
        new Random(19).NextBytes(package);
        var endpoint = Endpoint(openClientDownload: name => name == fileName ? new MemoryStream(package) : null);
        int released = 0;
        var (headers, body) = await DownloadResponseAsync(endpoint, method, $"/sharefile/{encoded}?v=1", () => released++);
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", headers);
        Assert.Contains("Content-Type: application/octet-stream\r\n", headers);
        Assert.Contains("X-Content-Type-Options: nosniff\r\n", headers);
        Assert.Contains($"Content-Length: {package.Length}\r\n", headers);
        Assert.Equal(1, released);
        if (method == "HEAD") Assert.Empty(body);
        else Assert.Equal(package, body);
    }

    [Theory]
    [InlineData("VPN_Client-2.7 (x64).msi", "VPN_Client-2.7 (x64).msi")]
    [InlineData("通研客户端.msi", "download.msi")]
    [InlineData("客户端", "download")]
    [InlineData("Client%22+\"win\".msi", "Client_22+_win_.msi")]
    public async Task SharedFileDispositionOffersAnAsciiFallbackAndRestoresTheOriginalName(string name, string fallback)
    {
        var encoded = Uri.EscapeDataString(name);
        string path = "/sharefile/" + encoded;
        var endpoint = Endpoint(openClientDownload: requested => requested == name ? new MemoryStream([1]) : null);
        var (get, _) = await DownloadResponseAsync(endpoint, "GET", path);
        var (head, _) = await DownloadResponseAsync(endpoint, "HEAD", path);
        const string prefix = "Content-Disposition:";
        static string DispositionLine(string headers) => Assert.Single(headers.Split("\r\n"),
            line => line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        string line = DispositionLine(get);
        Assert.Equal(line, DispositionLine(head));

        // 用 HTTP 头解析器验证优先文件名，字面 %22 与双引号在恢复后仍须可区分。
        var disposition = ContentDispositionHeaderValue.Parse(line[prefix.Length..].Trim());
        Assert.Equal("attachment", disposition.DispositionType);
        Assert.Equal(name, disposition.FileNameStar);
        Assert.Equal($"\"{fallback}\"", Assert.Single(disposition.Parameters, p => p.Name == "filename").Value);
        Assert.Equal($"Content-Disposition: attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}", line);
    }

    [Fact]
    public async Task PublishedPackageUsesCurrentVpnAddressAndDisablingWithdrawsTheFile()
    {
        var directory = Directory.CreateTempSubdirectory("vpn-portal-package-").FullName;
        var store = new VpnStore(directory);
        store.Migrate();
        const string actor = "operator";
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        var settings = store.Setup(new(Title, 8445, actor, secret, "vpn.example.test"), out var certificate);
        using var leaf = certificate.TargetCertificate;
        string cookie = store.LoginAdmin(actor, secret, "192.0.2.9")!.Cookie;
        const string name = "测试 包.run";
        byte[] content = [0, 13, 10, 255, 0, 173];
        var item = new ClientDownloadItem("linux", "any", name, "", true, Local: true);
        var saved = await store.SaveClientDownloadFileAsync(new(store.GetClientDownloads().Revision, [item]),
            name, (s, t) => s.WriteAsync(content, t).AsTask(), actor, cookie, default);

        var daemon = new VpnStore(directory, workerId: 2);
        var endpoint = Endpoint(readClientDownloads: daemon.GetClientDownloads, openClientDownload: daemon.OpenClientDownload);
        string path = "/sharefile/" + Uri.EscapeDataString(name);
        Assert.Equal("https://vpn.example.test:8445" + path, Assert.Single(daemon.GetClientDownloads().Items).Url);
        Assert.True(ClientDownloadItem.IsValidUrl(saved.Items[0].Url), saved.Items[0].Url);
        var (_, before) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        Assert.Contains($"href=\"https://vpn.example.test:8445{path}\"", before);
        var (headers, received) = await DownloadResponseAsync(endpoint, "GET", path);
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", headers);
        Assert.Equal(content, received);

        store.UpdateSettings(new(Title, 443, settings.Revision, "new.example.test"), actor, cookie);
        var (_, after) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        Assert.Contains($"href=\"https://new.example.test{path}\"", after);
        Assert.DoesNotContain("vpn.example.test:8445", after);
        store.SaveClientDownloads(saved with { Items = [item with { Enabled = false }] }, actor, cookie);
        var (_, disabled) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        Assert.DoesNotContain(path, disabled);
        var (unpublished, empty) = await DownloadResponseAsync(endpoint, "GET", path);
        Assert.StartsWith("HTTP/1.1 404 Not Found\r\n", unpublished);
        Assert.Empty(empty);
    }

    [Fact]
    public async Task PublishedPackageUsesThePublicPortWhileTheVpnListenerKeepsItsOwnPort()
    {
        const string actor = "operator";
        const string name = "测试 包+#%.run";
        const string externalName = "外部客户端.msi";
        const string externalUrl = "https://download.example.test/anyconnect/Client%20Setup.msi?token=a%2Bb&version=3#release";
        const int listenerPort = 8445;
        byte[] content = [0, 13, 10, 255, 0, 173];
        string directory = Directory.CreateTempSubdirectory("vpn-portal-public-port-").FullName;
        var store = new VpnStore(directory);
        store.Migrate();
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        var initial = store.Setup(new(Title, listenerPort, actor, secret, "vpn.example.test"), out var certificate);
        using var leaf = certificate.TargetCertificate;
        string cookie = store.LoginAdmin(actor, secret, "192.0.2.9")!.Cookie;
        var published = store.UpdateSettings(new(Title, listenerPort, initial.Revision, "vpn.example.test:10443"), actor, cookie);
        // 接入端口只进公开链接，监听设置与已有证书保持不变。
        Assert.Equal(listenerPort, published.VpnPort);
        Assert.Equal(initial.CertificateFingerprint, published.CertificateFingerprint);
        var local = new ClientDownloadItem("linux", "any", name, "", true, Local: true);
        var external = new ClientDownloadItem("windows", "x86", externalName, externalUrl, true);
        await store.SaveClientDownloadFileAsync(new(store.GetClientDownloads().Revision, [local, external]),
            name, (stream, token) => stream.WriteAsync(content, token).AsTask(), actor, cookie, default);

        var daemon = new VpnStore(directory, workerId: 2);
        var endpoint = Endpoint(readClientDownloads: daemon.GetClientDownloads, openClientDownload: daemon.OpenClientDownload);
        string path = "/sharefile/" + Uri.EscapeDataString(name);
        var before = DownloadLinks(await OpenLandingPageAsync());
        Assert.Equal("https://vpn.example.test:10443" + path, before[name]);
        Assert.Equal(externalUrl, before[externalName]);

        store.UpdateSettings(new(Title, listenerPort, published.Revision, "vpn.example.test:20443"), actor, cookie);
        Assert.Equal(listenerPort, daemon.GetSettings()!.VpnPort);
        var after = DownloadLinks(await OpenLandingPageAsync());
        Assert.Equal("https://vpn.example.test:20443" + path, after[name]);
        Assert.Equal(externalUrl, after[externalName]);
        var (headers, received) = await DownloadResponseAsync(endpoint, "GET", new Uri(after[name]).PathAndQuery);
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", headers);
        Assert.Equal(content, received);

        async Task<string> OpenLandingPageAsync()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var token = timeout.Token;
            var forward = new Pipe();
            var reverse = new Pipe();
            using var serverTransport = new TlsBootstrapTests.Duplex(reverse.Writer.AsStream(), forward.Reader.AsStream());
            using var clientTransport = new TlsBootstrapTests.Duplex(forward.Writer.AsStream(), reverse.Reader.AsStream());
            var server = endpoint.ServeTlsAsync(serverTransport, "192.0.2.9", () => certificate, token);
            await using var client = new SslStream(clientTransport, false, (_, actual, _, errors) =>
                actual?.GetCertHashString(HashAlgorithmName.SHA256) == leaf.GetCertHashString(HashAlgorithmName.SHA256) &&
                (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0);
            await client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "vpn.example.test", EnabledSslProtocols = SslProtocols.Tls12
            }, token);
            await client.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\n{HtmlAccept}\r\n"), token);
            using var reader = new BufferedStream(client);
            var (headers, html) = await MemoryTunnelTests.ReadHttpAsync(reader, token);
            Assert.Equal("HTTP/1.1 200 OK", headers[0]);
            await server;
            return html;
        }

        static Dictionary<string, string> DownloadLinks(string html)
        {
            var table = XElement.Parse(Regex.Match(html, """<table id="client-list"[^>]*>.*?</table>""",
                RegexOptions.Singleline).Value);
            return table.Descendants("a").ToDictionary(link => link.Value, link => link.Attribute("href")!.Value);
        }
    }

    [Theory]
    [InlineData("POST", "/sharefile/client.exe")]
    [InlineData("GET", "/sharefile/")]
    [InlineData("GET", "/sharefile/folder/client.exe")]
    [InlineData("GET", "/sharefile/%2e%2e")]
    [InlineData("GET", "/sharefile/file%2fname")]
    [InlineData("GET", "/sharefile/file%5Cname")]
    [InlineData("GET", "/sharefile/file%0D%0Aname")]
    [InlineData("GET", "/sharefile/file%3Z")]
    [InlineData("GET", "/sharefile/file%FF")]
    public async Task InvalidSharedFileRequestDoesNotOpenAnyFile(string method, string target)
    {
        var endpoint = Endpoint(openClientDownload: _ => throw new InvalidOperationException());
        var (headers, body) = await ExchangeAsync(endpoint, method, target, "");
        Assert.Equal("HTTP/1.1 404 Not Found", headers[0]);
        Assert.Empty(body);
    }

    [Fact]
    public async Task UnavailablePackageStorageReturnsServiceUnavailable()
    {
        var endpoint = Endpoint(openClientDownload: _ => throw new StoreFault(503, "STORAGE_UNAVAILABLE", "storage unavailable"));
        var (headers, body) = await ExchangeAsync(endpoint, "GET", "/sharefile/test.apk", "");
        Assert.Equal("HTTP/1.1 503 Service Unavailable", headers[0]);
        Assert.Empty(body);
    }

    [Fact]
    public async Task OnlyCompleteDownloadBodiesReportSuccessAndRecoverTheirOwnFile()
    {
        var events = new List<SyslogActivity>();
        bool broken = true;
        var endpoint = Endpoint(openClientDownload: name => name switch
        {
            "missing.pkg" => null,
            "source.pkg" when broken => new ShortSource(),
            _ => new MemoryStream([1, 2])
        }, activities: new(events.Add, TimeProvider.System));
        var (_, partial) = await DownloadResponseAsync(endpoint, "GET", "/sharefile/source.pkg");
        Assert.Single(partial);
        await DownloadResponseAsync(endpoint, "HEAD", "/sharefile/source.pkg");
        await DownloadResponseAsync(endpoint, "GET", "/sharefile/missing.pkg");
        Assert.Equal(("download.source.failed", 3), (Assert.Single(events).EventCode, events[0].Severity));
        await DownloadResponseAsync(endpoint, "GET", "/sharefile/other.pkg");
        broken = false;
        await DownloadResponseAsync(endpoint, "GET", "/sharefile/source.pkg");
        await DownloadResponseAsync(endpoint, "HEAD", "/sharefile/source.pkg");
        Assert.Equal([("vpn-storage", "download.source.failed", 3), ("vpn-daemon", "download.completed", 6),
            ("vpn-storage", "download.source.recovered", 5)], events.Select(e => (e.AppName, e.EventCode, e.Severity)));
    }

    // 已宣布两字节，在第一字节后提前结束，模拟本机源文件读取过程中被截断。
    private sealed class ShortSource() : MemoryStream([1])
    {
        public override long Length => 2;
    }

    [Fact]
    public async Task SlowDownloadsHaveIndependentAdmissionAndCancellationReleasesTheirSlots()
    {
        var events = new System.Collections.Concurrent.ConcurrentQueue<SyslogActivity>();
        var endpoint = Endpoint(openClientDownload: name => name == "test.apk" ? new MemoryStream([1]) : null,
            activities: new(events.Enqueue, TimeProvider.System));
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int released = 0;
        async Task DownloadAsync()
        {
            using var input = new MemoryStream("GET /sharefile/test.apk HTTP/1.1\r\n\r\n"u8.ToArray());
            using var output = new BlockedDownloadOutput();
            await endpoint.ServeAuthenticatedAsync(input, output, "192.0.2.9", cancel.Token, established: () =>
            {
                if (Interlocked.Increment(ref released) == VpnEndpoint.MaxConcurrentDownloads) started.SetResult();
            });
        }
        var transfers = Task.WhenAll(Enumerable.Range(0, VpnEndpoint.MaxConcurrentDownloads).Select(_ => DownloadAsync()));
        try
        {
            await started.Task.WaitAsync(cancel.Token);
            var (limited, _) = await ExchangeAsync(endpoint, "GET", "/sharefile/test.apk", "");
            Assert.Equal("HTTP/1.1 503 Service Unavailable", limited[0]);
            var (login, _) = await ExchangeAsync(endpoint, "GET", "/auth", "");
            Assert.Equal("HTTP/1.1 200 OK", login[0]);
        }
        finally
        {
            await cancel.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => transfers);
        }

        var (missing, _) = await ExchangeAsync(endpoint, "GET", "/sharefile/unpublished.apk", "");
        Assert.Equal("HTTP/1.1 404 Not Found", missing[0]);
        Assert.Contains(events, e => e.EventCode == "download.capacity" && e.Severity == 4);
        Assert.DoesNotContain(events, e => e.EventCode is "download.completed" or "download.source.failed");
        var (available, _) = await ExchangeAsync(endpoint, "GET", "/sharefile/test.apk", "");
        Assert.Equal("HTTP/1.1 200 OK", available[0]);
    }

    private sealed class BlockedDownloadOutput : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            new(Task.Delay(Timeout.Infinite, cancellationToken));
    }

    private static async Task<(string Headers, byte[] Body)> DownloadResponseAsync(VpnEndpoint endpoint,
        string method, string target, Action? established = null)
    {
        using var input = new MemoryStream(Encoding.ASCII.GetBytes($"{method} {target} HTTP/1.1\r\n\r\n"));
        using var output = new MemoryStream();
        await endpoint.ServeAuthenticatedAsync(input, output, "192.0.2.9", default, established: established);
        var response = output.ToArray().AsSpan();
        int split = response.IndexOf("\r\n\r\n"u8);
        Assert.True(split > 0);
        return (Encoding.ASCII.GetString(response[..split]), response[(split + 4)..].ToArray());
    }

    [Fact]
    public async Task BrowserSeesUpdatedTitleEvenWhenThereAreNoGroups()
    {
        string title = "研发入口";
        var endpoint = Endpoint(() => [], () => title);
        var (first, before) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        Assert.Equal("HTTP/1.1 200 OK", first[0]);
        Assert.Contains(title, WebUtility.HtmlDecode(before));

        title = "运维入口";
        var (second, after) = await ExchangeAsync(endpoint, "GET", "/", HtmlAccept);
        Assert.Equal(first[0], second[0]);
        Assert.Contains(title, WebUtility.HtmlDecode(after));
        Assert.DoesNotContain("研发入口", WebUtility.HtmlDecode(after));
    }

    [Theory]
    [InlineData("GET", "/", "")]
    [InlineData("GET", "/", "Accept: */*\r\n")]
    [InlineData("GET", "/", "Accept: text/html;q=0,*/*;q=0.8\r\n")]
    [InlineData("GET", "/", "Sec-Fetch-Mode: navigate\r\nAccept: text/html;q=0,*/*;q=0.8\r\n")]
    [InlineData("GET", "/", "Sec-Fetch-Mode: navigate\r\nAccept: */*\r\nAccept: text/html;q=0\r\n")]
    [InlineData("GET", "/", HtmlAccept + "User-Agent: AnyConnect Darwin_64 5.0.00556\r\n")]
    [InlineData("GET", "/", HtmlAccept + "User-Agent: Open AnyConnect VPN Agent v9.12\r\n")]
    [InlineData("GET", "/", HtmlAccept + "User-Agent: OpenConnect v9.12\r\n")]
    [InlineData("GET", "/", HtmlAccept + "X-Aggregate-Auth: 1\r\n")]
    [InlineData("GET", "/", HtmlAccept + "X-CSTP-Version: 1\r\n")]
    [InlineData("GET", "/", HtmlAccept + "Cookie: webvpn=synthetic-ticket\r\n")]
    [InlineData("GET", "/auth", HtmlAccept)]
    [InlineData("POST", "/", HtmlAccept)]
    public async Task AuthenticationRequestsStillReceiveGroupSelection(string method, string target, string headers)
    {
        string body = method == "POST" ? "<config-auth type=\"init\"/>" : "";
        var (lines, xml) = await ExchangeAsync(Endpoint(), method, target, headers, body);

        Assert.Equal("HTTP/1.1 200 OK", lines[0]);
        Assert.Contains("Content-Type: text/xml; charset=utf-8", lines, StringComparer.OrdinalIgnoreCase);
        var challenge = XElement.Parse(xml);
        Assert.Equal("auth-request", (string?)challenge.Attribute("type"));
        Assert.Contains(challenge.Descendants("option"), option => option.Value == Group);
    }

    [Theory]
    [InlineData("GET", "/missing", "404 Not Found")]
    [InlineData("GET", "/assets/unknown.png", "404 Not Found")]
    [InlineData("POST", "/assets/ios-app-store-guide.png", "404 Not Found")]
    [InlineData("POST", "/assets/download-portal.webp", "404 Not Found")]
    [InlineData("POST", "/favicon.ico", "404 Not Found")]
    [InlineData("GET", "/api/admin/v1/settings", "404 Not Found")]
    [InlineData("CONNECT", "/CSCOSSLC/tunnel", "401 Unauthorized")]
    public async Task BrowserHeadersPreservePathAndTunnelAuthorization(string method, string target, string status)
    {
        var (lines, body) = await ExchangeAsync(Endpoint(), method, target, HtmlAccept);
        Assert.Equal($"HTTP/1.1 {status}", lines[0]);
        Assert.Empty(body);
    }

    private static VpnEndpoint Endpoint(Func<string[]>? getGroups = null, Func<string?>? readPageTitle = null,
        Func<ClientDownloadSettings>? readClientDownloads = null, Func<string, Stream?>? openClientDownload = null,
        DaemonActivities? activities = null) =>
        new(new(Title, 443, "unit.test", "", 1), getGroups ?? (() => [Group]), (_, _, _, _) => null,
            (_, _) => null, null!, new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }),
            activities, readPageTitle: readPageTitle, readClientDownloads: readClientDownloads, openClientDownload: openClientDownload);

    private static async Task<(List<string> Headers, string Body)> ExchangeAsync(VpnEndpoint endpoint,
        string method, string target, string headers, string body = "")
    {
        string framing = body.Length == 0 ? "" : $"Content-Length: {Encoding.UTF8.GetByteCount(body)}\r\n";
        string request = $"{method} {target} HTTP/1.1\r\n{headers}Connection: close\r\n{framing}\r\n{body}";
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(request));
        using var output = new MemoryStream();
        await endpoint.ServeAuthenticatedAsync(input, output, "192.0.2.9", CancellationToken.None);
        output.Position = 0;
        var response = await MemoryTunnelTests.ReadHttpAsync(output, CancellationToken.None);
        // 读取器按照 Content-Length 取字节；含中文时也应恰好读完唯一的响应。
        Assert.Equal(output.Length, output.Position);
        return response;
    }
}
