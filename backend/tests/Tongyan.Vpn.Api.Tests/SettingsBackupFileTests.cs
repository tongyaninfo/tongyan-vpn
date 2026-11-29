using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Service;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class SettingsBackupFileTests
{
    private sealed class ImportedMailTransport(string expectedCode) : IEmailTransport
    {
        public Task<EmailTransportResult> SendAsync(EmailDeliveryJob job, EmailContent content, string authorizationCode,
            Func<bool> beginSubmission, CancellationToken token)
        {
            bool accepted = job.Settings.Host == "smtp.example.test" && job.Settings.Username == "vpn" &&
                authorizationCode == expectedCode && beginSubmission();
            return Task.FromResult(new EmailTransportResult(accepted ? "accepted" : "failed"));
        }
    }

    private static (VpnStore Store, string Password, string Cookie) Instance(string title)
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-portable-settings-").FullName);
        store.Migrate();
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        store.Setup(new(title, 443, "operator", password));
        return (store, password, store.LoginAdmin("operator", password, "local")!.Cookie);
    }

    [Theory]
    [InlineData("json")]
    [InlineData("sqlite")]
    public async Task IndependentInstancesUseRestoredSmtpAndKeepTheirOwnHttpsIdentity(string format)
    {
        var (source, password, sourceCookie) = Instance("Source");
        var (target, _, targetCookie) = Instance("Target");
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
        source.SaveEmailSettings(new()
        {
            Host = "smtp.example.test", Username = "vpn", SenderEmail = "vpn@example.test",
            AuthorizationCode = secret, Recipients = ["ops@example.test"], Enabled = true
        }, "operator", sourceCookie);
        var group = source.SaveGroup(null, new("PortableGroup", "192.0.2.0/27", [], [], ["198.51.100.0/24"], 30, false,
            1400, true), "operator", sourceCookie);
        var member = source.SaveUser(null,new("member","User",true,[group.Id],password),"operator",sourceCookie);
        source.SaveStaticIp(new(member.Id,group.Id,"192.0.2.19"),"operator",sourceCookie);
        var sourceSettings = source.GetSettings()!;
        source.UpdateSettings(new(sourceSettings.Title, sourceSettings.VpnPort, sourceSettings.Revision, "[2001:db8::90]:14443"),
            "operator", sourceCookie);
        var data = source.ExportSettingsBackup("operator", sourceCookie, format) with
        {
            Schedule = SettingsBackupSchedule.Default with { Enabled = true, Frequency = "weekly", Time = "08:15" }
        };
        var path = Path.Combine(source.DataDirectory, "sample." + format);
        SettingsBackupFile.Write(path, format, data);
        var transferred = Path.Combine(target.DataDirectory, "received." + format);
        File.Copy(path, transferred);
        var received = SettingsBackupFile.Read(transferred, format);
        Assert.Equal(data.Schedule, received.Schedule);
        Assert.Equal("[2001:db8::90]:14443", received.ClientHost);
        Assert.Equal(group.Id, Assert.Single(received.Groups).Id);
        Assert.True(received.SmtpAuthorizationCode == secret);
        if (format == "sqlite")
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder
                { DataSource = transferred, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "SELECT smtp_authorization_code FROM settings";
            Assert.True(secret.Equals(cmd.ExecuteScalar()));
        }
        var sourceCert = source.GetSettings()!.CertificateFingerprint;
        var targetCert = target.GetSettings()!.CertificateFingerprint;
        Assert.NotEqual(sourceCert, targetCert);
        var fileText = Encoding.UTF8.GetString(File.ReadAllBytes(transferred));
        Assert.False(fileText.Contains(sourceCert, StringComparison.OrdinalIgnoreCase));
        Assert.False(fileText.Contains("certificate", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(400, Assert.Throws<StoreFault>(() => target.PreviewSettingsBackup(
            received with { ClientHost = "vpn.example.test:0" }, "operator", targetCookie)).Status);
        var preview = target.PreviewSettingsBackup(received, "operator", targetCookie);
        target.ImportSettingsBackup(received, "operator", targetCookie, preview.State, format, Guid.NewGuid().ToString("N"));
        Assert.Equal(targetCert, target.GetSettings()!.CertificateFingerprint);
        Assert.Equal("[2001:db8::90]:14443", target.GetSettings()!.ClientHost);
        Assert.Equal(443, target.GetSettings()!.VpnPort);
        Assert.Equal("192.0.2.19",Assert.Single(target.ListStaticIps(group.Id,null,1,10).Items).Address);
        var login = target.LoginAdmin("operator", password, "local")!;
        var email = target.GetEmailSettings();
        Assert.True(target.ReadSmtpCredential(email.Revision) == secret);
        var testMail = target.QueueTestEmail(new("ops@example.test", email.Revision), "operator", login.Cookie);
        using var passwords = new MemoryUserMailPasswords();
        using var delivery = new EmailDelivery(target, new ImportedMailTransport(secret), passwords);
        Assert.True(await delivery.DeliverOneAsync(testMail.Id, default));
        Assert.Equal("accepted", target.GetEmailMessage(testMail.Id).Record.Status);
        Assert.False(File.Exists(Path.Combine(target.DataDirectory, "smtp-credential.key")));
        Assert.Equal("Source", target.GetSettings()!.Title);
    }

    [Fact]
    public void ForeignOrAlteredFileAndUnknownJsonFieldsAreRejected()
    {
        var (store, _, cookie) = Instance("QA");
        Assert.Throws<StoreFault>(() => SettingsBackupFile.Read(Path.Combine(store.DataDirectory, "vpn.sqlite3"), "sqlite"));
        var data = store.ExportSettingsBackup("operator", cookie, "sqlite");
        var path = Path.Combine(store.DataDirectory, "edited.sqlite3");
        SettingsBackupFile.Write(path, "sqlite", data);
        using (var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString()))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "CREATE TABLE unrelated(extra TEXT)";
            cmd.ExecuteNonQuery();
        }
        Assert.Throws<StoreFault>(() => SettingsBackupFile.Read(path, "sqlite"));
        var json = Path.Combine(store.DataDirectory, "unexpected.json");
        SettingsBackupFile.Write(json, "json", data);
        var edited = JsonNode.Parse(File.ReadAllText(json))!.AsObject();
        edited["settings"]!.AsObject()["certificateFingerprint"] = "fixture";
        File.WriteAllText(json, edited.ToJsonString());
        Assert.Throws<StoreFault>(() => SettingsBackupFile.Read(json, "json"));
    }
}
