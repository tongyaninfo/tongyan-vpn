using System.Net;
using System.Net.Http.Json;
using System.Collections.Concurrent;
using System.Net.Security;
using System.IO.Pipelines;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using MailKit.Security;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using MimeKit;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Service;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    // 用内存流重放 SMTP 收方的逐条响应，同时捕获真实 MailKit 客户端发出的 MIME。
    // 该替身不绑定端口，也不连接外部邮箱。
    private sealed class MailDialogue(string? finalReply) : Stream
    {
        private readonly Queue<string> replies = new(new[]
        {
            "220 mail.example.test ready\r\n", "250-mail.example.test\r\n250 8BITMIME\r\n",
            "250 sender accepted\r\n", "250 recipient accepted\r\n", "354 send data\r\n"
        }.Concat(finalReply == null ? [] : new[] { finalReply + "\r\n" }));
        private readonly MemoryStream client = new();
        private byte[] response = [];
        private int offset;
        public string Submitted => Encoding.UTF8.GetString(client.ToArray());
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int start, int count)
        {
            if (offset == response.Length)
            {
                if (!replies.TryDequeue(out var next)) return 0;
                response = Encoding.ASCII.GetBytes(next);
                offset = 0;
            }
            int size = Math.Min(count, response.Length - offset);
            Array.Copy(response, offset, buffer, start, size);
            offset += size;
            return size;
        }
        public override void Write(byte[] buffer, int start, int count) => client.Write(buffer, start, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public MimeMessage ReadMessage()
        {
            var text = Submitted;
            var data = text.IndexOf("DATA\r\n", StringComparison.Ordinal);
            var end = text.LastIndexOf("\r\n.\r\n", StringComparison.Ordinal);
            Assert.True(data >= 0 && end > data);
            return MimeMessage.Load(new MemoryStream(Encoding.UTF8.GetBytes(text[(data + 6)..(end + 2)])));
        }
    }

    [Theory]
    [InlineData("250 queued", "accepted", HttpStatusCode.OK)]
    [InlineData("450 please retry", "retry", HttpStatusCode.ServiceUnavailable)]
    [InlineData("550 mailbox unavailable", "failed", HttpStatusCode.ServiceUnavailable)]
    [InlineData(null, "unknown", HttpStatusCode.ServiceUnavailable)]
    public async Task EmailTestRouteReportsActualSmtpOutcomeAndStoresSameMime(string? finalReply, string expected, HttpStatusCode http)
    {
        var dialogue = new MailDialogue(finalReply);
        var transport = new SmtpEmailTransport((smtp, settings, security, token) =>
            smtp.ConnectAsync(dialogue, settings.Host, settings.Port, security, token));
        await using var app = await App(TemporaryDirectory(), b => b.Services.AddSingleton<IEmailTransport>(transport));
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        const string path = "notifications";
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(path + "/messages")).StatusCode);
        var csrf = await SignInSyslogAdministrator(client, password);
        var settings = new EmailSettingsRequest { Host = "mail.example.test", SenderEmail = "sender@example.test",
            Recipients = ["admin@example.test"], UseSsl = false, Port = 25, SubjectPrefix = "[测试机房]" };
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync(path + "/settings", settings)).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);
        var defaults = await Data(await client.GetAsync(path + "/settings"));
        Assert.True(defaults.GetProperty("useSsl").GetBoolean());
        Assert.False(defaults.GetProperty("enabled").GetBoolean());
        var saved = await Data(await client.PutAsJsonAsync(path + "/settings", settings));
        var revision = saved.GetProperty("revision").GetInt32();
        Assert.Equal(HttpStatusCode.Conflict, (await client.PutAsJsonAsync(path + "/settings", settings)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(path + "/test", new EmailTestRequest("other@example.test", revision))).StatusCode);
        var testRequest = new EmailTestRequest(settings.Recipients[0], revision);
        using var result = await client.PostAsJsonAsync(path + "/test", testRequest);
        Assert.Equal(http, result.StatusCode);
        var response = await result.Content.ReadFromJsonAsync<JsonElement>();
        var detail = response.GetProperty("data");
        var record = detail.GetProperty("record");
        Assert.Equal(expected, record.GetProperty("status").GetString());
        Assert.Equal(expected == "accepted", response.GetProperty("success").GetBoolean());
        using var mime = dialogue.ReadMessage();
        Assert.Equal("[测试机房] 测试邮件", mime.Subject);
        Assert.Equal(settings.Recipients[0], mime.To.Mailboxes.Single().Address);
        Assert.Equal(detail.GetProperty("html").GetString()!.TrimEnd(), Assert.IsType<string>(mime.HtmlBody).TrimEnd().ReplaceLineEndings("\n"));
        Assert.Equal(detail.GetProperty("plainText").GetString()!.TrimEnd(), Assert.IsType<string>(mime.TextBody).TrimEnd().ReplaceLineEndings("\n"));
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.PostAsJsonAsync(path + "/test", testRequest)).StatusCode);
        var page = await Data(await client.GetAsync(path + "/messages?kind=test&status=" + expected));
        Assert.Equal(1, page.GetProperty("total").GetInt32());
        Assert.False(page.GetProperty("items")[0].TryGetProperty("html", out _));
        var byId = await Data(await client.GetAsync(path + "/messages/" + record.GetProperty("id").GetString()));
        Assert.True(JsonElement.DeepEquals(detail, byId));
    }

    [Theory]
    [InlineData("implicit", SecureSocketOptions.SslOnConnect)]
    [InlineData("starttls", SecureSocketOptions.StartTls)]
    public async Task SmtpEncryptionStaysMandatoryWhenSelected(string mode, SecureSocketOptions expected)
    {
        var transport = new SmtpEmailTransport((_, _, security, _) =>
        {
            Assert.Equal(expected, security);
            throw new NotSupportedException("模拟服务端不支持指定的安全模式");
        });
        var detail = SampleEmail("test");
        var settings = new EmailSettings { SenderEmail = "sender@example.test", UseSsl = true, TlsMode = mode };
        var result = await transport.SendAsync(new(detail, settings, 1), EmailTemplates.Render(detail), "",
            () => throw new InvalidOperationException("不应提交邮件"), default);
        Assert.Equal(new EmailTransportResult("failed", "SMTP_TLS_FAILED"), result);
    }

    private static EmailMessageDetail SampleEmail(string kind) => new(
        new("123", kind, "pending", "admin@example.test", "", 4, 0, DateTimeOffset.UtcNow, null, null, null),
        new("vpn", "<u>{{title}}</u>", null, null, null, [], DateTimeOffset.UtcNow, kind == "loginFailure"),
        "[A&B]", null, null);

    [Theory]
    [InlineData("loginSuccess")][InlineData("loginFailure")][InlineData("lock")][InlineData("unlock")]
    [InlineData("test")][InlineData("userCreated")][InlineData("userUpdated")]
    public void AllEmailTemplatesAreEmbeddedAndRenderFieldsAsText(string kind)
    {
        var message = SampleEmail(kind);
        // 旧快照缺少下载字段时，不会从当前配置补写历史。
        Assert.DoesNotContain("客户端下载", EmailTemplates.Render(message).Html);
        var body = EmailTemplates.Render(message with { Context = message.Context with
        {
            ClientDownloads =
            [
                new("windows", "arm64", "client & enterprise.msi", "https://files.example.test/a?os=win&arch=arm", true),
                new("linux", "any", "disabled.bin", "https://files.example.test/disabled", false),
                new("macos", "any", "invalid.pkg", "http://files.example.test/insecure", true)
            ]
        } });
        if (kind is "userCreated" or "userUpdated")
        {
            // 核对收件人可见的表格行及链接，避免平台与下载文件错配。
            var table = XElement.Parse(Regex.Match(body.Html,
                """<table\b[^>]*aria-labelledby="client-downloads"[^>]*>.*?</table>""", RegexOptions.Singleline).Value);
            Assert.Equal(["适用平台", "安装包或获取方式"], table.Element("thead")!.Descendants("th").Select(th => th.Value));
            Assert.Collection(table.Element("tbody")!.Elements("tr"), row =>
            {
                Assert.Equal("Windows ARM64", row.Element("th")!.Value);
                var link = Assert.Single(row.Descendants("a"));
                Assert.Equal("client & enterprise.msi", link.Value);
                Assert.Equal("https://files.example.test/a?os=win&arch=arm", (string?)link.Attribute("href"));
            }, row =>
            {
                Assert.Equal("iOS / iPadOS", row.Element("th")!.Value);
                Assert.Contains("App Store", row.Element("td")!.Value);
            });
            Assert.Contains("Windows ARM64 · client & enterprise.msi：https://files.example.test/a?os=win&arch=arm", body.PlainText);
            Assert.Contains("iOS 用户请在 App Store 搜索“Cisco Secure Client”", body.PlainText);
            Assert.DoesNotContain("disabled.bin", body.PlainText);
            Assert.DoesNotContain("invalid.pkg", body.Html);
        }
        else
        {
            Assert.DoesNotContain("客户端下载", body.Html);
            Assert.DoesNotContain("App Store", body.PlainText);
        }
        Assert.Contains("[A&amp;B]", body.Html);
        Assert.Contains("&lt;u&gt;{{title}}&lt;/u&gt;", body.Html);
        Assert.Contains("<u>{{title}}</u>", body.PlainText);
        Assert.Contains("记录编号 123", body.PlainText);
        if (kind == "loginFailure") Assert.Contains("登录失败汇总", body.Subject);
    }

    [Theory]
    [InlineData("127.0.0.1", true)][InlineData("10.1.2.3", true)][InlineData("172.16.4.5", true)]
    [InlineData("172.32.1.2", false)][InlineData("192.168.4.2", true)][InlineData("203.0.113.5", false)]
    [InlineData("::ffff:192.168.1.1", true)][InlineData("fd00::1", true)][InlineData("2001:db8::1", false)]
    public void CleartextRelayRequiresPrivateAddress(string value, bool allowed) =>
        Assert.Equal(allowed, SmtpEmailTransport.IsPrivateRelay(IPAddress.Parse(value)));

    [Theory]
    [InlineData("implicit")]
    [InlineData("starttls")]
    public async Task EncryptedSmtpAuthenticatesAndSubmitsOverInMemoryTls(string mode)
    {
        var clientBound = new Pipe();
        var serverBound = new Pipe();
        using var clientWire = new SyslogWireTests.Duplex(clientBound.Reader.AsStream(), serverBound.Writer.AsStream());
        using var serverWire = new SyslogWireTests.Duplex(serverBound.Reader.AsStream(), clientBound.Writer.AsStream());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=mail.example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var settings = new EmailSettings { Host = "mail.example.test", SenderEmail = "sender@example.test", TlsMode = mode,
            Port = mode == "implicit" ? 465 : 587, HasAuthorizationCode = true };
        var secret = Password();
        var server = Receive();
        var transport = new SmtpEmailTransport(async (smtp, target, security, ct) =>
        {
            // 合成收方仅存于本次测试。只信任本次生成的精确证书，生产连接仍用系统链校验。
            smtp.ServerCertificateValidationCallback = (_, presented, _, _) => presented?.GetCertHashString() == cert.GetCertHashString();
            await smtp.ConnectAsync(clientWire, target.Host, target.Port, security, ct);
        });
        var detail = SampleEmail("test");
        Assert.Equal(new EmailTransportResult("accepted"),
            await transport.SendAsync(new(detail, settings, 1), EmailTemplates.Render(detail), secret, () => true, token));
        await server;

        async Task Receive()
        {
            if (mode == "starttls")
            {
                using var initial = new StreamReader(serverWire, Encoding.ASCII, false, 1024, leaveOpen: true);
                await Reply(serverWire, "220 mail.example.test ready");
                Assert.StartsWith("EHLO ", await initial.ReadLineAsync(token));
                await Reply(serverWire, "250-mail.example.test\r\n250 STARTTLS");
                Assert.Equal("STARTTLS", await initial.ReadLineAsync(token));
                await Reply(serverWire, "220 begin TLS");
            }
            await using var tls = new SslStream(serverWire, leaveInnerStreamOpen: true);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, token);
            using var input = new StreamReader(tls, Encoding.ASCII, false, 4096, leaveOpen: true);
            if (mode == "implicit") await Reply(tls, "220 mail.example.test ready");
            Assert.StartsWith("EHLO ", await input.ReadLineAsync(token));
            await Reply(tls, "250-mail.example.test\r\n250 AUTH PLAIN");
            var auth = (await input.ReadLineAsync(token))!;
            // 断言失败时也不得把 AUTH 行里的可逆 SASL 载荷写入测试输出。
            Assert.Equal("AUTH PLAIN", auth[..Math.Min(10, auth.Length)]);
            var encoded = auth.Length > 11 ? auth[11..] : "";
            if (encoded.Length == 0) { await Reply(tls, "334 "); encoded = (await input.ReadLineAsync(token))!; }
            Assert.True(Encoding.UTF8.GetString(Convert.FromBase64String(encoded)) == "\0" + settings.SenderEmail + "\0" + secret);
            await Reply(tls, "235 authenticated");
            Assert.StartsWith("MAIL FROM:", await input.ReadLineAsync(token));
            await Reply(tls, "250 sender accepted");
            Assert.StartsWith("RCPT TO:", await input.ReadLineAsync(token));
            await Reply(tls, "250 recipient accepted");
            Assert.Equal("DATA", await input.ReadLineAsync(token));
            await Reply(tls, "354 send data");
            while ((await input.ReadLineAsync(token)) is { } line && line != ".") { }
            await Reply(tls, "250 queued");
        }
        async Task Reply(Stream target, string value)
        {
            await target.WriteAsync(Encoding.ASCII.GetBytes(value + "\r\n"), token);
            await target.FlushAsync(token);
        }
    }

    private sealed class CredentialLogProbe(string[] credentials) : ILoggerProvider, ILogger
    {
        public bool Leaked { get; private set; }
        public ILogger CreateLogger(string name) => this;
        public bool IsEnabled(LogLevel level) => true;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error, Func<TState, Exception?, string> formatter)
        {
            if (credentials.Any(value => (formatter(state, error) + error).Contains(value, StringComparison.Ordinal))) Leaked = true;
        }
        public void Dispose() { }
    }

    private static void AssertCredentialsAbsent(string text, string[] credentials)
    {
        // 断言失败只报告布尔值，不在测试输出中打印原始邮件、口令或审计记录。
        foreach (var credential in credentials) Assert.False(text.Contains(credential, StringComparison.Ordinal));
    }

    [Fact]
    public async Task UserMailContainsConnectionDetailsAndOnlyTheRecipientReceivesTheNewPassword()
    {
        var directory = TemporaryDirectory();
        var createdPassword = Password();
        var resetPassword = Password();
        string[] credentials = [createdPassword, resetPassword];
        var probe = new CredentialLogProbe(credentials);
        var sent = new ConcurrentQueue<MailDialogue>();
        var transport = new SmtpEmailTransport((smtp, settings, security, token) =>
        {
            var wire = new MailDialogue("250 accepted");
            sent.Enqueue(wire);
            return smtp.ConnectAsync(wire, settings.Host, settings.Port, security, token);
        });
        await using var app = await App(directory, b =>
        {
            b.Services.AddSingleton<IEmailTransport>(transport);
            b.Logging.AddProvider(probe);
        });
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var adminPass = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(adminPass)));
        client.DefaultRequestHeaders.Add("X-CSRF-Token", await SignInSyslogAdministrator(client, adminPass));
        const string package = "桌面 客户端#.msi";
        var catalog = ClientDownloadDefaults.Create();
        var local = new ClientDownloadItem("windows", "any", package, "", true, Local: true);
        using var upload = UploadForm(catalog with { Items = [.. catalog.Items, local] }, package, [1, 2, 3]);
        await Data(await client.PutAsync("settings/client-downloads", upload));
        string expectedAddress = "https://vpn.example.test:1443";
        string expectedLocalUrl = expectedAddress + "/sharefile/" + Uri.EscapeDataString(package);
        var group = await Data(await client.PostAsJsonAsync("groups", Group()));
        await Data(await client.PutAsJsonAsync("notifications/settings", new EmailSettingsRequest
        { SenderEmail = "sender@example.test", Host = "127.0.0.1", Port = 25, UseSsl = false, Recipients = ["ops@example.test"] }));
        var request = new UserRequest("researcher", "User", true, [group.GetProperty("id").GetString()!], createdPassword)
            { Email = "researcher@example.test", SendEmail = true };
        var user = await Data(await client.PostAsJsonAsync("users", request));
        var path = "users/" + user.GetProperty("id").GetString();
        await CheckDelivered("userCreated", user, createdPassword);
        // 新邮件使用单独配置的对外映射端口，本机监听端口仍独立保存。
        var server = await Data(await client.GetAsync("settings"));
        var updatedSettings = await Data(await client.PutAsJsonAsync("settings", new SettingsRequest("科研接入", 443,
            server.GetProperty("revision").GetInt32(), "new-vpn.example.test:15443")));
        Assert.Equal(443, updatedSettings.GetProperty("vpnPort").GetInt32());
        expectedAddress = "https://new-vpn.example.test:15443";
        expectedLocalUrl = expectedAddress + "/sharefile/" + Uri.EscapeDataString(package);
        var reset = request with { Revision = user.GetProperty("revision").GetInt32(), Password = resetPassword,
            Confirmed = true, Reason = "测试重置" };
        user = await Data(await client.PutAsJsonAsync(path, reset));
        await CheckDelivered("userUpdated", user, resetPassword);
        user = await Data(await client.PutAsJsonAsync(path, reset with { Revision = user.GetProperty("revision").GetInt32(),
            Password = null, AllowMultiLogin = false }));
        await CheckDelivered("userUpdated", user, null);

        // 核对实际落盘的 SQLite 数据及其日志，不依赖字段名猜测是否有遗漏。
        foreach (var file in Directory.EnumerateFiles(directory, "*.sqlite3*"))
        {
            var bytes = File.ReadAllBytes(file);
            foreach (var credential in credentials)
                Assert.True(bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(credential)) < 0);
        }
        var audit = await Data(await client.GetAsync("audit"));
        AssertCredentialsAbsent(audit.GetRawText(), credentials);
        Assert.False(probe.Leaked);

        async Task CheckDelivered(string kind, JsonElement result, string? currentPassword)
        {
            Assert.Equal("queued", result.GetProperty("emailNotificationStatus").GetString());
            var store = app.Services.GetRequiredService<VpnStore>();
            var row = store.ListEmailMessages(kind: kind).Items[0];
            await app.Services.GetRequiredService<EmailDelivery>().DeliverOneAsync(row.Id, default);
            var detail = await Data(await client.GetAsync("notifications/messages/" + row.Id));
            Assert.Equal("accepted", detail.GetProperty("record").GetProperty("status").GetString());
            var serialized = detail.GetRawText() + result.GetRawText() + (await Data(await client.GetAsync("notifications/messages"))).GetRawText();
            AssertCredentialsAbsent(serialized, credentials);
            Assert.True(sent.TryDequeue(out var wire));
            using var mime = wire.ReadMessage();
            Assert.Equal(request.Email, Assert.Single(mime.To.Mailboxes).Address);
            Assert.Empty(mime.Cc); Assert.Empty(mime.Bcc);
            foreach (var download in ClientDownloadDefaults.Create().Items)
            {
                Assert.Contains($"href=\"{download.Url}\"", mime.HtmlBody);
                Assert.Contains(download.Url, mime.TextBody);
                Assert.Contains(download.Url, detail.GetProperty("plainText").GetString());
            }
            Assert.Contains($"href=\"{expectedLocalUrl}\"", mime.HtmlBody);
            Assert.Contains(expectedLocalUrl, mime.TextBody);
            Assert.Contains(expectedLocalUrl, detail.GetProperty("plainText").GetString());
            Assert.Contains($"VPN 接入地址：{expectedAddress}", mime.TextBody);
            Assert.Contains($">{expectedAddress}</td>", mime.HtmlBody);
            foreach (var value in new[] { Group().Name, request.Username })
            {
                Assert.Contains(value, mime.TextBody);
                Assert.Contains(value, WebUtility.HtmlDecode(mime.HtmlBody));
            }
            if (currentPassword == null)
            {
                Assert.Contains("原密码不变", mime.TextBody);
                AssertCredentialsAbsent(mime.TextBody!, credentials);
            }
            else
            {
                Assert.True(mime.TextBody!.Contains(currentPassword, StringComparison.Ordinal));
                Assert.True(WebUtility.HtmlDecode(mime.HtmlBody)!.Contains(currentPassword, StringComparison.Ordinal));
                Assert.Contains("已隐藏", detail.GetProperty("plainText").GetString());
                Assert.Null(app.Services.GetRequiredService<MemoryUserMailPasswords>().Read(row.Id));
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PasswordMailRetriesOnlyWithItsOwnAvailableCredential(bool restart)
    {
        var directory = TemporaryDirectory();
        var store = new VpnStore(directory);
        store.Migrate();
        var adminPassword = Password();
        store.Setup(Setup(adminPassword));
        var cookie = store.LoginAdmin("operator", adminPassword, "192.0.2.1")!.Cookie;
        store.SaveEmailSettings(new EmailSettingsRequest { Host = "127.0.0.1", SenderEmail = "sender@example.test", UseSsl = false },
            "operator", cookie);
        using var cache = new MemoryUserMailPasswords();
        var password = Password();
        var otherPassword = Password();
        var request = new UserRequest("first-user", "User", true, [], password) { Email = "first@example.test", SendEmail = true };
        store.SaveUser(null, request, "operator", cookie, cache.Stage);
        store.SaveUser(null, request with { Username = "other-user", Email = "other@example.test", Password = otherPassword }, "operator", cookie, cache.Stage);
        var id = Assert.Single(store.ListEmailMessages(recipient: "first@example.test").Items).Id;
        // 在首次渲染前替换清单，后续首次发送和重试均只能使用入队时的下载链接。
        var originalDownloads = store.GetClientDownloads();
        const string newerUrl = "https://downloads.example.test/later.msi";
        store.SaveClientDownloads(originalDownloads with { Items = [originalDownloads.Items[0] with { Url = newerUrl }] }, "operator", cookie);
        var wire = new MailDialogue("450 retry later");
        var transport = new SmtpEmailTransport((smtp, settings, security, token) => smtp.ConnectAsync(wire, settings.Host, settings.Port, security, token));
        using (var first = new EmailDelivery(store, transport, cache))
            Assert.True(await first.DeliverOneAsync(id, default));
        Assert.Equal("retry", store.GetEmailMessage(id).Record.Status);
        Assert.True(cache.Read(id) == password);
        // 用当前测试的独立数据库推进到下次重试，仅修改这一条已知任务的到期时间。
        using (var db = new SqliteConnection($"Data Source={Path.Combine(directory, "vpn.sqlite3")}"))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "UPDATE email_messages SET due=0 WHERE id=$id";
            cmd.Parameters.AddWithValue("$id", id);
            cmd.ExecuteNonQuery();
        }
        using var freshCache = new MemoryUserMailPasswords();
        wire = new MailDialogue("250 accepted");
        using (var second = new EmailDelivery(store, transport, restart ? freshCache : cache))
            Assert.True(await second.DeliverOneAsync(id, default));
        var detail = store.GetEmailMessage(id);
        Assert.DoesNotContain(newerUrl, detail.Html);
        Assert.All(originalDownloads.Items, item => Assert.Contains(item.Url, detail.PlainText));
        Assert.Equal(restart ? "failed" : "accepted", detail.Record.Status);
        if (restart)
        {
            Assert.Equal("EMAIL_PASSWORD_UNAVAILABLE", detail.Record.ErrorCode);
            Assert.Empty(wire.Submitted);
        }
        else
        {
            using var mime = wire.ReadMessage();
            Assert.DoesNotContain(newerUrl, mime.HtmlBody);
            Assert.All(originalDownloads.Items, item => Assert.Contains(item.Url, mime.TextBody));
            Assert.True(mime.TextBody!.Contains(password, StringComparison.Ordinal));
            Assert.False(mime.TextBody.Contains(otherPassword, StringComparison.Ordinal));
            Assert.Null(cache.Read(id));
        }
        Assert.False(detail.PlainText!.Contains(password, StringComparison.Ordinal));
    }

    [Fact]
    public void MaximumDownloadListAndUserGroupNamesFitTheStoredEmailSnapshot()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        var password = Password();
        store.Setup(Setup(password));
        var cookie = store.LoginAdmin("operator", password, "192.0.2.1")!.Cookie;
        store.SaveEmailSettings(new EmailSettingsRequest { Host = "127.0.0.1", SenderEmail = "sender@example.test", UseSsl = false },
            "operator", cookie);
        // 在既有限长内制造大量会被 HTML 转义的字符，覆盖实际快照写入上限。
        var url = "https://downloads.example.test/client?file=".PadRight(2048, '&');
        var entries = (from os in new[] { "windows", "macos", "android", "linux" }
                       from architecture in new[] { "x86", "arm64", "any" }
                       select new ClientDownloadItem(os, architecture, new string('"', 255), url, true)).ToArray();
        store.SaveClientDownloads(new(store.GetClientDownloads().Revision, entries), "operator", cookie);
        store.SaveUser(null, new UserRequest("member", "User", true, [], Password())
            { Email = "member@example.test", SendEmail = true }, "operator", cookie, (_, _) => true);
        var job = Assert.IsType<EmailDeliveryJob>(store.ClaimEmail());
        var groups = Enumerable.Range(0, 256).Select(n => n.ToString("D3").PadRight(64, '"')).ToArray();
        var content = EmailTemplates.Render(job.Message with { Context = job.Message.Context with { GroupNames = groups } });
        Assert.True(store.SaveEmailSnapshot(job.Message.Record.Id, job.Attempt, content.Subject, content.Html, content.PlainText));
        Assert.Equal(content.Html, store.GetEmailMessage(job.Message.Record.Id).Html);
    }

    private sealed class MailClock : TimeProvider
    {
        internal DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public void EphemeralPasswordsAreBoundedAndExpire()
    {
        var clock = new MailClock();
        using var cache = new MemoryUserMailPasswords(clock, capacity: 1, lifetime: TimeSpan.FromSeconds(1));
        Assert.True(cache.Stage(101, Password()));
        Assert.False(cache.Stage(101, Password()));
        Assert.False(cache.Stage(102, Password()));
        Assert.Null(cache.Read("102"));
        clock.Now += TimeSpan.FromSeconds(1);
        Assert.Null(cache.Read("101"));
        Assert.True(cache.Stage(102, Password()));
        clock.Now += TimeSpan.FromSeconds(1);
        cache.Prune();
        Assert.Null(cache.Read("102"));
    }
}
