using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class EmailStoreTests
{
    private const string Recipient = "operations@example.test";
    private static (VpnStore Store,string Cookie,string Password) Setup()
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-email-test-").FullName);
        store.Migrate();
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        store.Setup(new("Test",443,"operator",password));
        return (store, store.LoginAdmin("operator",password,"local")!.Cookie,password);
    }
    private static EmailSettingsRequest Settings() => new()
    {
        Host = "smtp.example.test", SenderEmail = "vpn@example.test", Recipients = [Recipient], LoginFailure = true,
        LoginSuccess = true, Lock = true, Unlock = true, Enabled = true
    };
    private static object? Sql(VpnStore store,string sql,params object[] args)
    {
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(store.DataDirectory,"vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = sql;
        for (int i=0; i<args.Length; i++) command.Parameters.AddWithValue($"$p{i}",args[i]);
        return command.ExecuteScalar();
    }

    [Theory]
    [InlineData("member", "engineering", true, true, "", "用户[member]->组[Engineering]登录成功")]
    [InlineData("member", null, true, true, "[测试机房]", "[测试机房] 用户[member]->组[Engineering]登录成功")]
    [InlineData("member", "engineering", false, false, "[测试机房]", "[测试机房] 用户[member]->组[Engineering]登录失败")]
    [InlineData("member", "Support", true, false, "", "用户[member]->组[Support]登录失败")]
    [InlineData("unregistered", "Engineering", false, false, "", "用户[未知账号]->组[Engineering]登录失败")]
    [InlineData("member", "unknown-group", false, false, "", "用户[member]->组[未知组]登录失败")]
    [InlineData("member", null, false, false, "", "用户[member]->组[未知组]登录失败")]
    public void VpnLoginMailUsesTheAccountAndGroupInTheQueuedAndRenderedSubject(string username, string? selectedGroup,
        bool passwordMatches, bool succeeded, string prefix, string expectedSubject)
    {
        var (store, cookie, password) = Setup();
        var group = store.SaveGroup(null, new("Engineering", "192.0.2.0/28", [], [], ["192.0.2.0/28"], 30, false, 1400, true),
            "operator", cookie);
        store.SaveGroup(null, new("Support", "198.51.100.0/28", [], [], ["198.51.100.0/28"], 30, false, 1400, true),
            "operator", cookie);
        store.SaveUser(null, new("member", "User", true, [group.Id], password), "operator", cookie);
        store.SaveEmailSettings(Settings() with { SubjectPrefix = prefix }, "operator", cookie);

        var identity = store.AuthenticateVpn(username, passwordMatches ? password : "wrong", selectedGroup, "192.0.2.20");

        Assert.Equal(succeeded, identity is not null);
        var row = Assert.Single(store.ListEmailMessages(kind: succeeded ? "loginSuccess" : "loginFailure").Items);
        Assert.Equal(expectedSubject, row.Subject);
        Assert.Equal(expectedSubject, EmailTemplates.Render(store.GetEmailMessage(row.Id)).Subject);
    }

    [Theory]
    [InlineData("accepted", 6)]
    [InlineData("retry", 4)]
    [InlineData("unknown", 4)]
    [InlineData("failed", 3)]
    public async Task AutomaticMailPublishesOneCommittedResultWithoutMessageContent(string outcome, int severity)
    {
        var (store, cookie, password) = Setup();
        store.SaveEmailSettings(Settings(), "operator", cookie);
        var events = new List<SyslogActivity>();
        string id;
        await using (var buffer = new BufferedSyslogActivities(events.Add))
        {
            store.AttachSyslogPublisher(buffer);
            store.LoginAdmin("operator", password, "192.0.2.20");
            id = Assert.Single(store.ListEmailMessages(kind: "loginSuccess").Items).Id;
            var job = Assert.IsType<EmailDeliveryJob>(store.ClaimEmail(id));
            Assert.True(store.SaveEmailSnapshot(id, job.Attempt, "private", "<p>private</p>", "private"));
            Assert.True(store.BeginEmailTransport(id, job.Attempt));
            store.FinishEmail(id, job.Attempt, outcome, "PRIVATE_DIAGNOSTIC");
            store.FinishEmail(id, job.Attempt, outcome, "PRIVATE_DIAGNOSTIC");
        }
        var result = Assert.Single(events, e => e.AppName == "vpn-mail");
        Assert.Equal(("mail.delivery." + outcome, severity), (result.EventCode, result.Severity));
        Assert.Equal(id, result.Fields!["objectId"]);
        Assert.Equal(outcome == "accepted" ? 1 : 2, result.Fields.Count);
        if (outcome != "accepted") Assert.Equal("EMAIL_DELIVERY_ERROR", result.Fields["reasonCode"]);
    }

    [Fact]
    public async Task InterruptedEmailIsRecoveredInBoundedSummaries()
    {
        var (store, _, _) = Setup();
        Sql(store, """
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<600)
            INSERT INTO email_messages(id,audit_id,kind,status,recipient,subject,prefix,context,attempts,occurred,due,claimed,transport)
            SELECT i,i,CASE WHEN i%2=0 THEN 'test' ELSE 'lock' END,'sending','test@example.test','private','','{}',
                CASE WHEN i%3=0 THEN 4 ELSE 1 END,$p0,$p0,0,i%3=1 FROM n
            """, DateTimeOffset.UtcNow.UtcTicks);
        var events = new List<SyslogActivity>();
        await using (var buffer = new BufferedSyslogActivities(events.Add))
        {
            store.AttachSyslogPublisher(buffer);
            store.MaintainEmail();
            store.MaintainEmail();
        }
        var outcomes = events.Where(e => e.AppName is "vpn-mail" or "vpn-admin").ToArray();
        Assert.Equal(6, outcomes.Length);
        Assert.All(outcomes, e =>
        {
            Assert.Equal("100", e.Fields!["count"]);
            Assert.Equal("EMAIL_WORKER_INTERRUPTED", e.Fields["reasonCode"]);
            Assert.Equal(2, e.Fields.Count);
        });
        Assert.Equal(200L, Sql(store, "SELECT count(*) FROM email_messages WHERE status='failed'"));
        Assert.Equal(200L, Sql(store, "SELECT count(*) FROM email_messages WHERE status='retry'"));
        Assert.Equal(200L, Sql(store, "SELECT count(*) FROM email_messages WHERE status='unknown'"));
    }

    [Fact]
    public void CredentialsStayWriteOnlyAndCannotFollowNewHostOrPlaintextSettings()
    {
        var (store,cookie,_) = Setup();
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
        var request = Settings() with { AuthorizationCode = secret };
        var saved = store.SaveEmailSettings(request,"operator",cookie);
        Assert.True(saved.HasAuthorizationCode);
        Assert.Equal(secret,store.ReadSmtpCredential(saved.Revision));
        Assert.DoesNotContain(secret,request.ToString());
        Assert.DoesNotContain(secret,JsonSerializer.Serialize(saved));
        Assert.Equal(secret, Sql(store,"SELECT credential FROM email_settings"));
        Assert.False(File.Exists(Path.Combine(store.DataDirectory, "smtp-credential.key")));
        var keep = request with { Revision = saved.Revision, AuthorizationCode = null };
        Assert.True(store.SaveEmailSettings(keep,"operator",cookie).HasAuthorizationCode);
        Assert.Throws<StoreFault>(() => store.SaveEmailSettings(keep with { Host = "other.example.test" },"operator",cookie));
        Assert.Throws<StoreFault>(() => store.SaveEmailSettings(keep with { UseSsl = false },"operator",cookie));
        Assert.Throws<StoreFault>(() => store.SaveEmailSettings(keep with { SubjectPrefix = "Alert\r\nBcc: elsewhere" },"operator",cookie));
        var cleared = store.SaveEmailSettings(keep with { UseSsl = false, ClearAuthorizationCode = true },"operator",cookie);
        Assert.False(cleared.HasAuthorizationCode);
        Assert.False(cleared.UseSsl);
        var incomplete = keep with { UseSsl = true, Revision = cleared.Revision, Username = "smtp-account" };
        Assert.Equal(400,Assert.Throws<StoreFault>(() => store.SaveEmailSettings(incomplete,"operator",cookie)).Status);
        Assert.False(store.SaveEmailSettings(incomplete with { Enabled = false },"operator",cookie).HasAuthorizationCode);
        Assert.Throws<StoreFault>(() => store.SaveEmailSettings(keep,"operator",cookie));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExistingEncryptedCredentialConvertsOnceOrRemainsRecoverable(bool hasLegacyKey)
    {
        var (store, cookie, _) = Setup();
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var request = Settings() with { AuthorizationCode = secret };
        var saved = store.SaveEmailSettings(request, "operator", cookie);
        var key = RandomNumberGenerator.GetBytes(32);
        var plain = Encoding.UTF8.GetBytes(secret);
        var legacy = new byte[28 + plain.Length];
        RandomNumberGenerator.Fill(legacy.AsSpan(0, 12));
        using (var aes = new AesGcm(key, 16))
            aes.Encrypt(legacy.AsSpan(0, 12), plain, legacy.AsSpan(28), legacy.AsSpan(12, 16), "vpn-smtp-v1"u8);
        Sql(store, "UPDATE email_settings SET credential=$p0 WHERE id=1", legacy);
        if (hasLegacyKey)
        {
            var mode = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) mode.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using var file = new FileStream(Path.Combine(store.DataDirectory, "smtp-credential.key"), mode);
            file.Write(key);
        }
        store.Migrate();
        store.Migrate();
        var startup = new List<SyslogActivity>();
        await using (var buffer = new BufferedSyslogActivities(startup.Add))
            store.AttachSyslogPublisher(buffer);
        var mail = startup.Where(e => e.AppName == "vpn-mail");
        if (hasLegacyKey) Assert.Empty(mail);
        else
        {
            var pending = Assert.Single(mail);
            Assert.Equal(("smtp.credential.pending", 4), (pending.EventCode, pending.Severity));
            Assert.Null(pending.Fields);
        }
        if (hasLegacyKey)
        {
            Assert.Equal(secret, Sql(store, "SELECT credential FROM email_settings"));
            Assert.Equal(secret, store.ReadSmtpCredential(saved.Revision));
        }
        else
        {
            Assert.Equal("blob", Sql(store, "SELECT typeof(credential) FROM email_settings"));
            Assert.Equal("EMAIL_CREDENTIAL_UNAVAILABLE", Assert.Throws<StoreFault>(() => store.ReadSmtpCredential(saved.Revision)).Code);
            var updated = store.SaveEmailSettings(request with { Revision = saved.Revision }, "operator", cookie);
            Assert.Equal(secret, store.ReadSmtpCredential(updated.Revision));
        }
    }

    [Fact]
    public void FailedAuthAggregatesAndLockExpirySharesOneTransactionWithAudit()
    {
        var (store,cookie,password) = Setup();
        store.SaveEmailSettings(Settings(),"operator",cookie);
        Assert.NotNull(store.LoginAdmin("operator",password,"192.0.2.2"));
        Assert.NotNull(store.LoginAdmin("operator",password,"192.0.2.2"));
        var suppressed = Assert.Single(store.ListEmailMessages(kind:"loginSuccess",status:"suppressed").Items);
        Assert.Equal("[通研VPN] 登录成功通知", EmailTemplates.Render(store.GetEmailMessage(suppressed.Id)).Subject);
        for (int i=0; i<8; i++) Assert.Null(store.LoginAdmin("operator","wrong","192.0.2.3"));
        Assert.Equal(429,Assert.Throws<StoreFault>(() => store.LoginAdmin("operator",password,"192.0.2.3")).Status);
        var failures = store.ListEmailMessages(kind:"loginFailure").Items;
        Assert.Equal(2, failures.Count);
        Assert.Equal(8, failures.Sum(r => r.Count));
        var summary = store.GetEmailMessage(failures.Single(r => r.Count == 7).Id);
        Assert.True(summary.Context.IsSummary);
        Assert.NotNull(summary.Context.LastOccurredUtc);
        Assert.Equal("[通研VPN] 登录失败汇总", EmailTemplates.Render(summary).Subject);
        Assert.Null(store.ClaimEmail(summary.Record.Id));
        var locked = Assert.Single(store.ListEmailMessages(kind:"lock").Items);
        Assert.Equal("account",store.GetEmailMessage(locked.Id).Context.Scope);
        Sql(store,"UPDATE auth_failures SET expires_utc=$p0",DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"));
        store.MaintainEmail();
        store.MaintainEmail();
        var unlock = Assert.Single(store.ListEmailMessages(kind:"unlock").Items);
        Assert.Equal("operator",store.GetEmailMessage(unlock.Id).Context.Username);
        Assert.Equal(1L,Sql(store,"SELECT count(*) FROM audit WHERE id=$p0 AND action='auth.unlock.expired'",unlock.AuditId!));
        var count = store.ListEmailMessages().Total;
        Sql(store,"CREATE TRIGGER fail_mail BEFORE INSERT ON email_messages BEGIN SELECT RAISE(ABORT,'fixture'); END;");
        var audits = store.ListAudit().Total;
        Assert.Throws<SqliteException>(() => store.LoginAdmin("operator",password,"192.0.2.9"));
        Assert.Equal(audits,store.ListAudit().Total);
        Assert.Equal(count,store.ListEmailMessages().Total);
    }

    [Theory]
    [InlineData("email", false)]
    [InlineData("email-case", true)]
    [InlineData("password", true)]
    [InlineData("disable", true)]
    [InlineData("delete", false)]
    public void PasswordNoticeValidatesCurrentRecipientAndAccessBeforeTransfer(string change, bool afterClaim)
    {
        var (store,cookie,_) = Setup();
        store.SaveEmailSettings(Settings() with { Enabled = false },"operator",cookie);
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        Sql(store,"UPDATE settings SET client_host='vpn.example.test'");
        var group = store.SaveGroup(null,new("Engineering","192.0.2.0/28",[],[],["192.0.2.0/28"],30,false,1400,true),
            "operator",cookie);
        var user = store.SaveUser(null,new("newuser","User",true,[group.Id],password)
            { Email = "newuser@example.test", SendEmail = true },"operator",cookie, (_,_) => true);
        var row = Assert.Single(store.ListEmailMessages(kind:"userCreated").Items);
        var detail = store.GetEmailMessage(row.Id);
        Assert.True(detail.Context.IncludesNewPassword);
        Assert.Equal(user.Id,detail.Context.UserId);
        Assert.Contains("vpn.example.test",detail.Context.ClientAddress);
        Assert.Equal(new[] {"Engineering"},detail.Context.GroupNames);
        Assert.DoesNotContain(password, JsonSerializer.Serialize(detail));
        EmailDeliveryJob? claimed = afterClaim ? store.ClaimEmail(row.Id) : null;
        if (afterClaim)
        {
            Assert.NotNull(claimed);
            Assert.True(store.SaveEmailSnapshot(row.Id,claimed.Attempt,"账号","<p>已隐藏</p>","已隐藏"));
        }
        switch (change)
        {
            case "email":
                Sql(store,"UPDATE users SET email='new-address@example.test' WHERE id=$p0",user.Id);
                break;
            case "email-case":
                // 邮箱本地部分仅大小写不同也可能属于不同收件人。
                Sql(store,"UPDATE users SET email='NewUser@example.test' WHERE id=$p0",user.Id);
                break;
            case "password":
                Sql(store,"UPDATE users SET vpn_auth_revision=vpn_auth_revision+1 WHERE id=$p0",user.Id);
                break;
            case "disable":
                Sql(store,"UPDATE users SET enabled=0 WHERE id=$p0",user.Id);
                break;
            case "delete":
                Sql(store,"DELETE FROM users WHERE id=$p0",user.Id);
                break;
        }
        if (afterClaim) Assert.False(store.BeginEmailTransport(row.Id,claimed!.Attempt));
        else
        {
            long? releasedId = null;
            Assert.Null(store.ClaimEmail(row.Id,id => releasedId = id));
            Assert.Equal(row.Id,releasedId?.ToString());
        }
        var result = store.GetEmailMessage(row.Id);
        Assert.Equal("suppressed",result.Record.Status);
        Assert.Equal("EMAIL_USER_CHANGED",result.Record.ErrorCode);
    }

    [Fact]
    public void DisabledSnapshotCanBeDeliveredButNewAddressRevokesOldOrdinaryNotice()
    {
        var (store,cookie,_) = Setup();
        store.SaveEmailSettings(Settings() with { Enabled = false },"operator",cookie);
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var user = store.SaveUser(null,new("newuser","User",false,[],password)
            { Email = "newuser@example.test", SendEmail = true },"operator",cookie, (_,_) => true);
        var created = Assert.Single(store.ListEmailMessages(kind:"userCreated").Items);
        var first = store.ClaimEmail(created.Id)!;
        Assert.False(first.Message.Context.UserEnabled);
        Assert.True(store.SaveEmailSnapshot(created.Id,first.Attempt,"账号","<p>已隐藏</p>","已隐藏"));
        Assert.True(store.BeginEmailTransport(created.Id,first.Attempt));
        store.FinishEmail(created.Id,first.Attempt,"accepted");
        user = store.SaveUser(user.Id,new("renamed","User",false,[],Revision:user.Revision)
            { SendEmail = true },"operator",cookie);
        var edited = Assert.Single(store.ListEmailMessages(kind:"userUpdated").Items);
        Assert.False(store.GetEmailMessage(edited.Id).Context.IncludesNewPassword);
        var job = store.ClaimEmail(edited.Id)!;
        Assert.True(store.SaveEmailSnapshot(edited.Id,job.Attempt,"账号","<p>已修改</p>","已修改"));
        store.SaveUser(user.Id,new("renamed","User",false,[],Revision:user.Revision)
            { Email = "other@example.test" },"operator",cookie);
        Assert.False(store.BeginEmailTransport(edited.Id,job.Attempt));
        Assert.Equal("EMAIL_USER_CHANGED",store.GetEmailMessage(edited.Id).Record.ErrorCode);
    }

    [Fact]
    public void DurableClaimSnapshotRecoveryAndReservedHourlyQuota()
    {
        var (store,cookie,password) = Setup();
        var settings = store.SaveEmailSettings(Settings() with { HourlyLimit = 5 }, "operator",cookie);
        var test = store.QueueTestEmail(new(Recipient,settings.Revision),"operator",cookie);
        var at = test.OccurredUtc;
        Assert.Equal(test.Id,Assert.Single(store.ListEmailMessages(kind:"test",from:at,to:at.AddTicks(1)).Items).Id);
        Assert.Empty(store.ListEmailMessages(kind:"test",from:at.AddTicks(-1),to:at).Items);
        Assert.Equal(400,Assert.Throws<StoreFault>(() => store.ListEmailMessages(from:at,to:at)).Status);
        var limit = Assert.Throws<StoreFault>(() => store.QueueTestEmail(new(Recipient,settings.Revision),"operator",cookie));
        Assert.Equal("EMAIL_TEST_LIMIT",limit.Code);
        var job = store.ClaimEmail(test.Id)!;
        Assert.Null(new VpnStore(store.DataDirectory,2).ClaimEmail(test.Id));
        Assert.True(store.SaveEmailSnapshot(test.Id,job.Attempt,"主题","<p>正文</p>","正文"));
        Assert.True(store.BeginEmailTransport(test.Id,job.Attempt));
        Sql(store,"UPDATE email_messages SET claimed=0 WHERE id=$p0",test.Id);
        store.MaintainEmail();
        Assert.Equal("unknown",store.GetEmailMessage(test.Id).Record.Status);
        store.FinishEmail(test.Id,job.Attempt,"accepted");
        Assert.Equal("unknown",store.GetEmailMessage(test.Id).Record.Status);
        for (int i=0; i<4; i++)
        {
            Assert.NotNull(store.LoginAdmin("operator",password,$"192.0.2.{i+1}"));
            var latest = store.ListEmailMessages(kind:"loginSuccess").Items[0];
            var claimed = store.ClaimEmail(latest.Id);
            if (i==3) Assert.Null(claimed);
            else
            {
                Assert.NotNull(claimed);
                Assert.True(store.SaveEmailSnapshot(latest.Id,claimed.Attempt,"ok","<p>ok</p>","ok"));
                Assert.True(store.BeginEmailTransport(latest.Id,claimed.Attempt));
                store.FinishEmail(latest.Id,claimed.Attempt,"accepted");
            }
        }
        for (int i=0; i<8; i++) Assert.Null(store.LoginAdmin("missing","wrong","192.0.2.10"));
        var lockJob = store.ClaimEmail();
        Assert.Equal("lock",lockJob!.Message.Record.Kind);
        Assert.Null(lockJob.Message.Context.Username);
        Assert.Null(store.ClaimEmail());
    }
}
