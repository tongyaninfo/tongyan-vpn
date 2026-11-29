using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class SettingsBackupStoreTests
{
    private static (VpnStore Store, string Cookie, string Password) Create(string actor, string hostname)
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-backup-store-").FullName);
        store.Migrate();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        store.Setup(new("配置测试", 443, actor, password, hostname));
        return (store, store.LoginAdmin(actor, password, "local")!.Cookie, password);
    }

    [Theory]
    [InlineData("retry", "suppressed")]
    [InlineData("accepted", "accepted")]
    public void SameHostRestoreRevokesOnlineAccessAndSettlesInflightEmail(string smtpResult, string expectedStatus)
    {
        var (store, cookie, password) = Create("owner","local.example.test");
        var group = store.SaveGroup(null,new("team","192.0.2.0/28",[],[],["198.51.100.0/24"],60,false,1400,true),"owner",cookie);
        var member = store.SaveUser(null,new("member","User",true,[group.Id],password),"owner",cookie);
        var old = store.AuthenticateVpn("member",password,"team","192.0.2.1")!;
        var email = store.SaveEmailSettings(new() { Host = "smtp.example.test", SenderEmail = "sender@example.test",
            Recipients = ["operations@example.test"], Enabled = true }, "owner",cookie);
        var message = store.QueueTestEmail(new("operations@example.test",email.Revision),"owner",cookie);
        var job = store.ClaimEmail(message.Id)!;
        Assert.True(store.SaveEmailSnapshot(message.Id,job.Attempt,"test","html","text"));
        Assert.True(store.BeginEmailTransport(message.Id,job.Attempt));
        var data = store.ExportSettingsBackup("owner",cookie,"json");
        var preview = store.PreviewSettingsBackup(data,"owner",cookie);
        store.ImportSettingsBackup(data,"owner",cookie,preview.State,"json",Guid.NewGuid().ToString("N"));
        var current = store.ValidateVpnAccess(member.Id,group.Name)!;
        Assert.True(current.UserRevision > old.UserRevision);
        Assert.True(current.Group.Revision > old.Group.Revision);
        Assert.Equal("192.0.2.1",store.ListUsers().Items.Single(u => u.Id == member.Id).LastVpnLoginIp);
        store.FinishEmail(message.Id,job.Attempt,smtpResult,"SMTP_TEMPORARY_REJECTION");
        Assert.Equal(expectedStatus,store.GetEmailMessage(message.Id).Record.Status);
        Assert.Null(store.ClaimEmail(message.Id));
        Assert.Contains(store.ListAudit().Items, a => a.Action == "email.test." + expectedStatus);
    }

    [Fact]
    public async Task CrossHostRestorePreservesTargetCertificateAndHistoryAndRetainsRestoredLogins()
    {
        var (source, sourceCookie, sourcePassword) = Create("source", "source-cert.example.test");
        var (target, targetCookie, _) = Create("target", "target-cert.example.test");
        var group = source.SaveGroup(null, new("team", "192.0.2.0/28", [], [], ["198.51.100.0/24"],
            60, false, 1400, true) { WelcomeBanner = "测试", AllowIntraGroupAccess = false }, "source", sourceCookie);
        source.SaveUser(null, new("member", "User", true, [group.Id], sourcePassword)
            { Email = "member@example.test", AllowCrossGroupAccess = false }, "source", sourceCookie);
        string smtp = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        source.SaveEmailSettings(new() { Host = "smtp.example.test", SenderEmail = "mail@example.test",
            AuthorizationCode = smtp, SenderName = "测试邮件" }, "source", sourceCookie);
        var download = new ClientDownloadItem("windows", "x86", "example.msi", "", true, true);
        var archived = source.GetClientDownloads().Items[0] with { Enabled = false };
        await source.SaveClientDownloadFileAsync(new(1,[archived, download]), download.FileName,
            (stream, token) => stream.WriteAsync(Encoding.UTF8.GetBytes("test package"), token).AsTask(), "source", sourceCookie, default);
        source.SaveSessionAuditRetention(new(30,1,true), 90, "source", sourceCookie);
        source.SaveSyslogSettings(new(true,"udp","syslog.example.test",514,false,1), "source", sourceCookie);
        var sourceRule = source.SaveSecurityRule(new(90, 1, 1), "source", sourceCookie);
        var targetRule = target.SaveSecurityRule(new(60, 1, 1), "target", targetCookie);
        source.SavePasswordPolicy(PasswordPolicy.Default with { MinimumLength = 16, RequireDigit = true }, "source", sourceCookie);
        var targetPasswordPolicy = target.SavePasswordPolicy(PasswordPolicy.Default with { MinimumLength = 18, RequireSymbol = true },
            "target", targetCookie);
        var now = DateTimeOffset.UtcNow;
        var sourceEvent = new SecurityEvent(source.NewSecurityEventId(), now, "192.0.2.200",
            "vpn-tls", SecurityReasons.UnsupportedRequest, "/source-security-fixture", true);
        var targetEvent = sourceEvent with { Id = target.NewSecurityEventId(), SourceIp = "192.0.2.201", RequestTarget = "/target-security-fixture" };
        Assert.True(source.WriteSecurityEvents([new(sourceEvent, sourceRule.Revision, null)], now));
        Assert.True(target.WriteSecurityEvents([new(targetEvent, targetRule.Revision, null)], now));
        var targetBan = Assert.Single(target.ListSecurityBans(null, 1, 20).Items);
        var cert = target.GetSettings()!;
        var data = source.ExportSettingsBackup("source", sourceCookie, "json");
        Assert.DoesNotContain("source-cert.example.test", JsonSerializer.Serialize(data));
        Assert.DoesNotContain("Certificate", JsonSerializer.Serialize(data));
        Assert.DoesNotContain(sourcePassword, JsonSerializer.Serialize(data));
        Assert.DoesNotContain("source-security-fixture", JsonSerializer.Serialize(data));
        Assert.DoesNotContain("PasswordPolicy", JsonSerializer.Serialize(data));
        Assert.Equal(smtp, data.SmtpAuthorizationCode);
        var duplicate = data with { ClientDownloads = data.ClientDownloads.Select(d => d with { Enabled = true }).ToArray() };
        Assert.Equal(400, Assert.Throws<StoreFault>(() => target.PreviewSettingsBackup(duplicate, "target", targetCookie)).Status);
        var preview = target.PreviewSettingsBackup(data, "target", targetCookie);
        Assert.Equal([download.FileName], preview.MissingClientFiles);
        var op = Guid.NewGuid().ToString("N");
        target.ImportSettingsBackup(data, "target", targetCookie, preview.State, "json", op);
        Assert.True(target.WasSettingsBackupRestored(op));
        Assert.Null(target.ReadAdmin(targetCookie));
        Assert.Equal((cert.Hostname,cert.CertificateFingerprint), (target.GetSettings()!.Hostname,target.GetSettings()!.CertificateFingerprint));
        Assert.Contains(target.ListAudit().Items, a => a.Actor == "target" && a.Action == "admin.login");
        Assert.DoesNotContain(target.ListUsers().Items, u => u.Username == "target");
        Assert.NotNull(target.LoginAdmin("source",sourcePassword,"local"));
        var access = target.AuthenticateVpn("member",sourcePassword,"team","local");
        Assert.Equal(group.Id, access!.Group.Id);
        Assert.False(access.Group.AllowIntraGroupAccess);
        Assert.False(access.AllowCrossGroupAccess);
        Assert.Equal("测试", access.Group.WelcomeBanner);
        var settings = target.GetEmailSettings();
        Assert.Equal(smtp, target.ReadSmtpCredential(settings.Revision));
        Assert.Equal(30,target.GetSessionAuditRetention(90).Days);
        Assert.True(target.GetSyslogSettings().Enabled);
        Assert.Equal(targetRule, target.GetSecurityRule());
        Assert.Equal(targetPasswordPolicy, target.GetPasswordPolicy());
        Assert.Equal(targetEvent, Assert.Single(target.ListSecurityEvents(null, 1, 20).Items));
        Assert.Equal(targetBan, Assert.Single(target.ListSecurityBans(null, 1, 20).Items));
        var downloads = target.GetClientDownloads().Items;
        Assert.Equal(archived, Assert.Single(downloads, item => !item.Local));
        var restored = Assert.Single(downloads, item => item.Local);
        Assert.False(restored.Enabled);
        Assert.Null(target.OpenClientDownload(download.FileName));
    }

    [Fact]
    public void StalePreviewAndUnavailableAuditKeepConfigurationAndSessionIntact()
    {
        var (store,cookie,_) = Create("owner","local.example.test");
        var data = store.ExportSettingsBackup("owner",cookie,"sqlite");
        var changed = data with { Title = "还原目标" };
        var preview = store.PreviewSettingsBackup(changed,"owner",cookie);
        store.SaveGroup(null, new("new-group", "192.0.2.0/28", [], [], ["198.51.100.0/24"],60,false,1400,true),
            "owner", cookie);
        var op = Guid.NewGuid().ToString("N");
        Assert.Equal(409,Assert.Throws<StoreFault>(() => store.ImportSettingsBackup(changed,"owner",cookie,preview.State,"sqlite",op)).Status);
        var fresh = store.PreviewSettingsBackup(changed,"owner",cookie);
        Assert.NotEqual(preview.State, fresh.State);
        var invalid = data with { Users = [data.Users[0] with { Enabled = false }] };
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.PreviewSettingsBackup(invalid,"owner",cookie)).Status);
        var broken = data with { Users = [data.Users[0] with { PasswordHash = "invalid" }] };
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.PreviewSettingsBackup(broken,"owner",cookie)).Status);
        // 仅破坏隔离夹具中的审计写入，用真实事务验证数据和会话可以同时回滚。
        using var db = new SqliteConnection($"Data Source={Path.Combine(store.DataDirectory,"vpn.sqlite3")};Pooling=False");
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = """
            CREATE TRIGGER reject_restore BEFORE INSERT ON audit WHEN NEW.action='settings.backup.restore'
            BEGIN SELECT RAISE(ABORT,'fixture'); END
            """;
        command.ExecuteNonQuery();
        Assert.Throws<SqliteException>(() => store.ImportSettingsBackup(changed,"owner",cookie,fresh.State,"sqlite",op));
        Assert.False(store.WasSettingsBackupRestored(op));
        Assert.NotNull(store.ReadAdmin(cookie));
        Assert.Equal(data.Title, store.GetSettings()!.Title);
        Assert.Single(store.ListGroups().Items);
    }
}
