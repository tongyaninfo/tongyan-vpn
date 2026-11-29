using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class SyslogStoreTests
{
    private static readonly PasswordPolicy Version15Policy = new(14, true, false, true, false, 4);
    private static VpnStore Empty() => new(Directory.CreateTempSubdirectory("vpn-syslog-test-").FullName);

    private static SqliteConnection Open(string path)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        db.Open();
        return db;
    }

    private static object? Sql(SqliteConnection db, string sql)
    {
        using var command = db.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private static SqliteConnection SeedPriorVersion(VpnStore store, int version)
    {
        var schema = typeof(VpnStore).Assembly.GetType("Tongyan.Vpn.Storage.Data.Schema")!;
        var initial = (string)schema.GetField("Initial", BindingFlags.Public | BindingFlags.Static)!.GetRawConstantValue()!;
        var appId = (int)schema.GetField("ApplicationId")!.GetRawConstantValue()!;
        var db = Open(Path.Combine(store.DataDirectory, "vpn.sqlite3"));
        Sql(db, "PRAGMA journal_mode=WAL");
        Sql(db, initial);
        Sql(db, $"PRAGMA user_version=1; PRAGMA application_id={appId}");
        Sql(db, "INSERT INTO migration_history VALUES(1,'2026-01-01'); INSERT INTO audit VALUES(99,'2026-01-01','operator','admin.logout','login');");
        Sql(db, "INSERT INTO vpn_groups VALUES(5,'legacy','192.0.2.0/28','[]','[]','[]','[]',60,0,1400,1,1,4)");
        Sql(db, "INSERT INTO users(id,username,role,enabled,password_hash,revision) VALUES(8,'legacy-member','User',1,'fixture',9); INSERT INTO memberships VALUES(8,5);");
        if (version >= 2)
        {
            Sql(db, (string)schema.GetField("SyslogV2")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(2,'2026-01-02'); PRAGMA user_version=2");
        }
        if (version >= 3)
        {
            Sql(db, (string)schema.GetField("WelcomeBannerV3")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(3,'2026-01-03'); PRAGMA user_version=3");
        }
        if (version >= 4)
        {
            Sql(db, (string)schema.GetField("TrafficV4")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(4,'2026-01-04'); PRAGMA user_version=4");
        }
        if (version >= 5)
        {
            Sql(db, (string)schema.GetField("SessionAuditV5")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(5,'2026-01-05'); PRAGMA user_version=5");
            var group = new GroupInfo("5", "legacy", "192.0.2.0/28", [], [], [], 60, false, 1400, true, 4);
            var snapshot = JsonSerializer.SerializeToNode(group)!.AsObject();
            snapshot.Remove("AllowIntraGroupAccess");
            // v5 历史快照仍带有旧设备限额，升级时需逐字保留。
            snapshot["MaxSessions"] = 1;
            using var insert = db.CreateCommand();
            insert.CommandText = "INSERT INTO policy_versions VALUES(5,4,$snapshot,'2026-01-05')";
            insert.Parameters.AddWithValue("$snapshot", snapshot.ToJsonString());
            insert.ExecuteNonQuery();
        }
        if (version >= 6)
        {
            Sql(db, (string)schema.GetField("GroupSessionsV6")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(6,'2026-01-06'); PRAGMA user_version=6");
        }
        if (version >= 7)
        {
            Sql(db, (string)schema.GetField("UserMultiLoginV7")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(7,'2026-01-07'); PRAGMA user_version=7");
        }
        if (version >= 8)
        {
            Sql(db, (string)schema.GetField("EmailV8")!.GetRawConstantValue()!);
            Sql(db, "UPDATE users SET email='legacy@example.test' WHERE id=8");
            Sql(db, "INSERT INTO migration_history VALUES(8,'2026-01-08'); PRAGMA user_version=8");
        }
        if (version >= 9)
        {
            Sql(db, (string)schema.GetField("ClientDownloadsV9")!.GetRawConstantValue()!);
            using var seed = db.CreateCommand();
            seed.CommandText = "INSERT INTO client_download_settings VALUES(1,1,$items)";
            seed.Parameters.AddWithValue("$items", JsonSerializer.Serialize(ClientDownloadDefaults.Create().Items));
            seed.ExecuteNonQuery();
            Sql(db, "INSERT INTO migration_history VALUES(9,'2026-01-09'); PRAGMA user_version=9");
        }
        if (version >= 10)
        {
            Sql(db, (string)schema.GetField("PeerAccessV10")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(10,'2026-01-10'); PRAGMA user_version=10");
        }
        if (version >= 11)
        {
            Sql(db, (string)schema.GetField("StaticIpv4V11")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(11,'2026-01-11'); PRAGMA user_version=11");
        }
        if (version >= 12)
        {
            Sql(db, (string)schema.GetField("McpV12")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO settings(id,title,vpn_port,hostname,certificate_fingerprint,certificate_file,revision) VALUES(1,'legacy',443,'vpn.example.test','fixture','fixture.pfx',9)");
            Sql(db, "INSERT INTO mcp_settings VALUES(1,'legacy-instance',0,30,1); INSERT INTO migration_history VALUES(12,'2026-01-12'); PRAGMA user_version=12");
        }
        if (version >= 13)
        {
            Sql(db, (string)schema.GetField("IPLocationV13")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(13,'2026-01-13'); PRAGMA user_version=13");
        }
        if (version >= 14)
        {
            Sql(db, (string)schema.GetField("SecurityV14")!.GetRawConstantValue()!);
            long now = DateTimeOffset.UtcNow.UtcTicks;
            Sql(db, FormattableString.Invariant($"""
                UPDATE security_state SET window_seconds=90,revision=2,ban_generation=1;
                INSERT INTO security_events VALUES(10,{now},'192.0.2.23','vpn-tls','unsupported_request','/fixture',1,NULL);
                INSERT INTO security_bans(id,source_ip,banned_ticks,trigger_count,trigger_event_id) VALUES(11,'192.0.2.23',{now},5,10);
                INSERT INTO migration_history VALUES(14,'2026-01-14'); PRAGMA user_version=14;
                """));
        }
        if (version >= 15)
        {
            Sql(db, (string)schema.GetField("PasswordPolicyV15")!.GetRawConstantValue()!);
            Sql(db, FormattableString.Invariant($"""
                UPDATE password_policy SET minimum_length={Version15Policy.MinimumLength},require_uppercase=1,require_digit=1,
                    revision={Version15Policy.Revision} WHERE id=1;
                INSERT INTO migration_history VALUES(15,'2026-01-15'); PRAGMA user_version=15;
                """));
        }
        if (version >= 16)
        {
            Sql(db, (string)schema.GetField("PasswordPolicyV16")!.GetRawConstantValue()!);
            Sql(db, "INSERT INTO migration_history VALUES(16,'2026-01-16'); PRAGMA user_version=16");
        }
        return db;
    }

    [Fact]
    public void SecurityLoginMigrationKeepsMappedSourceLocksAndLegacyHistory()
    {
        var store = Empty();
        using var db = SeedPriorVersion(store, 16);
        const string source = "192.0.2.51";
        var mapped = System.Net.IPAddress.Parse(source).MapToIPv6().ToString();
        var sourceKey = "source:" + Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(mapped)));
        var now = DateTimeOffset.UtcNow;
        Sql(db, FormattableString.Invariant($"""
            INSERT INTO auth_failures VALUES('{sourceKey}',40,'{now.AddMinutes(5):O}');
            INSERT INTO audit VALUES(98,'{now:O}','legacy-member','vpn.login.denied','login');
            """));

        store.Migrate();
        var history = Assert.Single(store.ListSecurityLoginFailures(null, null, "vpn", null, null, 1, 10).Items);
        Assert.Equal("legacy-member", history.Username);
        Assert.Equal("login_denied", history.ReasonCode);
        Assert.Null(history.SourceIp);
        Assert.Null(history.SourceLockedUntil);
        Assert.Equal(429, Assert.Throws<StoreFault>(() => store.LoginAdmin("unrecognized", "synthetic-test-value", source)).Status);
        Assert.Equal(429, Assert.Throws<StoreFault>(() => store.LoginAdmin("unrecognized", "synthetic-test-value", mapped)).Status);
        Assert.Single(store.ListSecurityLoginFailures(null, null, null, null, null, 1, 10).Items);

        store.PruneExpired(now.AddMinutes(6), 90, 180);
        Assert.Single(store.ListAudit().Items, row => row.Action == "auth.unlock.expired");
        Assert.Null(store.LoginAdmin("unrecognized", "synthetic-test-value", source));
        Assert.Equal(source, Assert.Single(store.ListSecurityLoginFailures(null, mapped, null, null, null, 1, 10).Items).SourceIp);
    }

    private sealed class Capture(VpnStore store, string cookie) : IDisposable
    {
        private BufferedSyslogActivities? buffer;
        internal SyslogSettings Settings { get; set; } = store.GetSyslogSettings();
        public void Deconstruct(out VpnStore outStore, out string outCookie, out SyslogSettings outSettings) =>
            (outStore, outCookie, outSettings) = (store, cookie, Settings);
        public void Flush()
        {
            // 先换到新缓冲，再等旧缓冲完全排空，无需固定延时或假定后台线程调度顺序。
            var previous = buffer;
            buffer = new BufferedSyslogActivities(a => store.QueueSyslog(a), store.RecordSyslogDrops);
            store.AttachSyslogPublisher(buffer);
            previous?.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        public void Dispose() => buffer?.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }

    private static Capture Configured()
    {
        var store = Empty();
        store.Migrate();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
        store.Setup(new("Test", 443, "operator", password));
        string cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
        var initial = store.GetSyslogSettings();
        var capture = new Capture(store, cookie);
        capture.Flush();
        Assert.False(initial.Enabled);
        Assert.False(initial.IgnoreSslErrors);
        var settings = store.SaveSyslogSettings(initial with { Enabled = true, Host = "collector.example", Protocol = "TCP", Port = 514, IgnoreSslErrors = true }, "operator", cookie);
        Assert.False(settings.IgnoreSslErrors);
        Assert.Equal("tcp", settings.Protocol);
        capture.Settings = settings;
        capture.Flush();
        return capture;
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    [InlineData(16)]
    public async Task ConcurrentMigrationBacksUpCommittedWalAndPreservesExistingHistory(int sourceVersion)
    {
        var store = Empty();
        using var db = SeedPriorVersion(store, sourceVersion);
        await Task.WhenAll(Task.Run(store.Migrate), Task.Run(new VpnStore(store.DataDirectory).Migrate));
        Assert.Equal(17L, Sql(db, "PRAGMA user_version"));
        Assert.Equal(17L, Sql(db, "SELECT COUNT(*) FROM migration_history"));
        Assert.Equal(new SecurityLoginRule(8, 40, 1), store.GetSecurityLoginRule());
        Assert.Equal(sourceVersion >= 15 ? Version15Policy : PasswordPolicy.Default, store.GetPasswordPolicy());
        Assert.Equal(0L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='password_policy_next'"));
        Assert.Equal(sourceVersion >= 14 ? new SecurityRule(90, 5, 2) : new SecurityRule(120, 5, 1), store.GetSecurityRule());
        var events = store.ListSecurityEvents(null, 1, 20);
        var bans = store.ListSecurityBans(null, 1, 20);
        if (sourceVersion >= 14)
        {
            Assert.Equal("/fixture", Assert.Single(events.Items).RequestTarget);
            Assert.Equal("10", Assert.Single(bans.Items).TriggerEventId);
        }
        else
        {
            Assert.Empty(events.Items);
            Assert.Empty(bans.Items);
        }
        Assert.Equal(7L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('settings') WHERE name GLOB 'ip_location_*'"));
        Assert.Equal(new IPLocationSettings(), store.GetIPLocationSettings());
        if (sourceVersion >= 12) Assert.Equal(9, store.GetSettings()!.Revision);
        Assert.Equal(1L, Sql(db, "SELECT count(*) FROM memberships WHERE static_ipv4_offset IS NULL AND static_ipv4_revision=0"));
        Assert.Equal(ClientDownloadDefaults.Create().Items, store.GetClientDownloads().Items);
        var user = Assert.Single(store.ListUsers().Items);
        Assert.Equal(sourceVersion >= 8 ? "legacy@example.test" : null, user.Email);
        Assert.False(store.GetEmailSettings().Enabled);
        Assert.True(user.AllowMultiLogin);
        Assert.True(user.AllowIntraGroupAccess);
        Assert.True(user.AllowCrossGroupAccess);
        Assert.Equal(9, user.Revision);
        Assert.Equal(user.Revision, store.ValidateVpnAccess(user.Id, "legacy")!.UserRevision);
        Assert.Throws<SqliteException>(() => Sql(db, "UPDATE users SET allow_multi_login=2 WHERE id=8"));
        Assert.Equal(1L, Sql(db, "SELECT COUNT(*) FROM audit WHERE id=99"));
        var legacy = Assert.Single(store.ListGroups().Items);
        Assert.True(legacy.AllowIntraGroupAccess);
        Assert.Throws<SqliteException>(() => Sql(db, "UPDATE users SET allow_intra_group_access=2 WHERE id=8"));
        Assert.Throws<SqliteException>(() => Sql(db, "UPDATE users SET allow_cross_group_access=-1 WHERE id=8"));
        Assert.Throws<SqliteException>(() => Sql(db, "UPDATE vpn_groups SET allow_intra_group_access=2 WHERE id=5"));
        Assert.Equal(4, legacy.Revision);
        Assert.Equal(1L, Sql(db, "SELECT max_sessions FROM vpn_groups WHERE id=5"));
        Assert.Equal(128L, Sql(db, "SELECT max_group_sessions FROM vpn_groups WHERE id=5"));
        Assert.Throws<SqliteException>(() => Sql(db, "UPDATE vpn_groups SET max_group_sessions=1.5 WHERE id=5"));
        Assert.Equal("", legacy.WelcomeBanner);
        var path = Assert.Single(Directory.EnumerateFiles(store.DataDirectory, $"vpn-pre-v{sourceVersion + 1}-*.sqlite3"));
        using var backup = Open(path);
        Assert.Equal((long)sourceVersion, Sql(backup, "PRAGMA user_version"));
        Assert.Equal(sourceVersion >= 13 ? 7L : 0L,
            Sql(backup, "SELECT COUNT(*) FROM pragma_table_info('settings') WHERE name GLOB 'ip_location_*'"));
        Assert.Equal(sourceVersion >= 14 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM sqlite_schema WHERE name='security_state'"));
        Assert.Equal(sourceVersion >= 15 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM sqlite_schema WHERE name='password_policy'"));
        if (sourceVersion >= 15)
        {
            Assert.Equal((long)Version15Policy.Revision, Sql(backup, "SELECT revision FROM password_policy WHERE id=1"));
            if (sourceVersion == 15)
                Assert.Throws<SqliteException>(() => Sql(backup, "UPDATE password_policy SET minimum_length=7 WHERE id=1"));
            Sql(db, "UPDATE password_policy SET minimum_length=7 WHERE id=1");
            Assert.Equal(Version15Policy with { MinimumLength = 7 }, store.GetPasswordPolicy());
        }
        Assert.Equal(sourceVersion >= 9 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM sqlite_schema WHERE name='client_download_settings'"));
        Assert.Equal(sourceVersion >= 10 ? 2L : 0L, Sql(backup, "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name IN ('allow_intra_group_access','allow_cross_group_access')"));
        Assert.Equal(sourceVersion >= 10 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM pragma_table_info('vpn_groups') WHERE name='allow_intra_group_access'"));
        Assert.Equal(sourceVersion >= 11 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM pragma_table_info('memberships') WHERE name='static_ipv4_offset'"));
        Assert.Equal(1L, Sql(backup, "SELECT COUNT(*) FROM audit WHERE id=99"));
        Assert.Equal(sourceVersion >= 3 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM pragma_table_info('vpn_groups') WHERE name='welcome_banner'"));
        Assert.Equal(sourceVersion >= 4 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM sqlite_schema WHERE name='traffic_10s'"));
        Assert.Equal(sourceVersion >= 6 ? 1L : 0L, Sql(backup, "SELECT COUNT(*) FROM pragma_table_info('vpn_groups') WHERE name='max_group_sessions'"));
        Assert.Equal(sourceVersion >= 7 ? 2L : 0L, Sql(backup, "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name IN ('allow_multi_login','vpn_auth_revision')"));
        if (sourceVersion >= 5)
        {
            const string policy = "SELECT snapshot FROM policy_versions WHERE group_id=5 AND revision=4";
            var snapshot = (string)Sql(db, policy)!;
            Assert.Equal(Sql(backup, policy), snapshot);
            var restored = JsonSerializer.Deserialize<GroupInfo>(snapshot)!;
            Assert.Equal(legacy.Name, restored.Name);
            Assert.Equal(legacy.Revision, restored.Revision);
        }
        Assert.Equal(1L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='traffic_10s'"));
        Assert.False(store.GetSyslogSettings().Enabled);
        Assert.Equal(0, store.GetSyslogStatus().Pending);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    public void MigrationFailureLeavesThePreviousSchemaAndHistoryIntact(int sourceVersion)
    {
        var store = Empty();
        using var db = SeedPriorVersion(store, sourceVersion);
        Sql(db, $"CREATE TRIGGER reject_upgrade BEFORE INSERT ON migration_history WHEN NEW.version={sourceVersion + 1} BEGIN SELECT RAISE(ABORT,'test'); END;");
        Assert.Throws<SqliteException>(store.Migrate);
        Assert.Equal((long)sourceVersion, Sql(db, "PRAGMA user_version"));
        Assert.Equal((long)sourceVersion, Sql(db, "SELECT COUNT(*) FROM migration_history"));
        Assert.Equal(sourceVersion >= 14 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='security_state'"));
        Assert.Equal(sourceVersion >= 15 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='password_policy'"));
        Assert.Equal(0L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='password_policy_next'"));
        if (sourceVersion >= 15)
        {
            Assert.Equal(Version15Policy, store.GetPasswordPolicy());
            Assert.Throws<SqliteException>(() => Sql(db, "UPDATE password_policy SET minimum_length=7 WHERE id=1"));
        }
        if (sourceVersion >= 14) Assert.Equal(1L, Sql(db, "SELECT COUNT(*) FROM security_bans WHERE id=11 AND released_ticks IS NULL"));
        Assert.Equal(sourceVersion >= 9 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='client_download_settings'"));
        Assert.Equal(sourceVersion >= 10 ? 2L : 0L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name IN ('allow_intra_group_access','allow_cross_group_access')"));
        Assert.Equal(sourceVersion >= 10 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('vpn_groups') WHERE name='allow_intra_group_access'"));
        Assert.Equal(sourceVersion >= 11 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('memberships') WHERE name='static_ipv4_offset'"));
        Assert.Equal(sourceVersion == 1 ? 0L : 1L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='syslog_settings'"));
        Assert.Equal(sourceVersion >= 3 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('vpn_groups') WHERE name='welcome_banner'"));
        Assert.Equal(sourceVersion >= 4 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='traffic_10s'"));
        Assert.Equal(sourceVersion >= 4 ? 2L : 0L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name LIKE 'last_vpn_login_%'"));
        Assert.Equal(sourceVersion >= 6 ? 1L : 0L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('vpn_groups') WHERE name='max_group_sessions'"));
        Assert.Equal(sourceVersion >= 7 ? 2L : 0L, Sql(db, "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name IN ('allow_multi_login','vpn_auth_revision')"));
    }

    [Fact]
    public void OrdinaryVpnDenialsKeepTheirAuditIdAndUseInfoWhileLockAndAdminDenialUseWarning()
    {
        using var capture = Configured();
        var (store, _, target) = capture;
        for (int attempt = 0; attempt < 8; attempt++)
            Assert.Null(store.AuthenticateVpn("absent-user", "synthetic-wrong", "test-group", "192.0.2.21"));
        Assert.Null(store.LoginAdmin("operator", "synthetic-wrong", "192.0.2.22"));
        capture.Flush();

        var batch = store.ReadSyslogBatch(target);
        var denied = batch.Where(e => e.Activity.EventCode == "vpn.login.denied").ToArray();
        Assert.Equal(8, denied.Length);
        var auditIds = store.ListAudit().Items.Where(a => a.Action == "vpn.login.denied").Select(a => a.Id).ToHashSet();
        Assert.All(denied, entry =>
        {
            Assert.Contains(entry.EventId, auditIds);
            Assert.Equal(("vpn-auth", 6), (entry.Activity.AppName, entry.Activity.Severity));
            Assert.Equal("192.0.2.21", entry.Activity.Fields!["sourceIp"]);
            var wire = Tongyan.Vpn.Api.Common.SyslogMessage.Format(entry, 1200, out _);
            Assert.StartsWith("<134>1 ", System.Text.Encoding.UTF8.GetString(wire));
        });
        Assert.Equal(4, Assert.Single(batch, e => e.Activity.EventCode == "auth.lock").Activity.Severity);
        Assert.Equal(4, Assert.Single(batch, e => e.Activity.EventCode == "admin.login.denied").Activity.Severity);
    }

    [Fact]
    public async Task ACommittedStartupMigrationIsHandedOffOnceWhenThePublisherAttaches()
    {
        var store = Empty();
        using (SeedPriorVersion(store, 10)) { }
        store.Migrate();
        List<SyslogActivity> observed = [];
        await using (var buffer = new BufferedSyslogActivities(observed.Add))
        {
            store.AttachSyslogPublisher(buffer);
            store.Migrate();
            store.AttachSyslogPublisher(buffer);
        }
        var migrated = Assert.Single(observed, a => a.EventCode == "storage.migrated");
        using var db = Open(Path.Combine(store.DataDirectory, "vpn.sqlite3"));
        string? version = Convert.ToString(Sql(db, "PRAGMA user_version"), System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(("vpn-storage", 5, version), (migrated.AppName, migrated.Severity, migrated.Fields!["revision"]));
    }

    [Fact]
    public void RevisionTargetAndTlsPolicyFenceDeliveryAndOlderBufferedActivities()
    {
        using var capture = Configured();
        var (store, cookie, settings) = capture;
        var fields = new Dictionary<string, string> { ["reasonCode"] = "malformed", ["authorization"] = "test-secret",
            ["sourceIp"] = "192.0.2.8", ["mtu"] = "1400" };
        var oldBuffered = new SyslogActivity("vpn-protocol", "protocol.rejected", 4, fields);
        var id = store.QueueSyslog(oldBuffered);
        var queued = Assert.Single(store.ReadSyslogBatch(settings), e => e.EventId == id);
        Assert.Equal("malformed", queued.Activity.Fields!["reasonCode"]);
        // sourceIp 与 mtu 都是其他事件的合法字段，在协议拒绝事件中仍须移除。
        Assert.Single(queued.Activity.Fields!);
        var changed = store.SaveSyslogSettings(settings with { Protocol = "tls", Port = 6514, IgnoreSslErrors = true }, "operator", cookie);
        capture.Flush();
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.SaveSyslogSettings(settings, "operator", cookie)).Status);
        Assert.Null(store.QueueSyslog(oldBuffered));
        Assert.True(store.GetSyslogStatus().Dropped[4] > 0);
        Assert.Empty(store.ReadSyslogBatch(settings));
        Assert.False(store.CompleteSyslog(settings, queued, "written"));
        Assert.True(store.GetSyslogStatus().Paused >= 2);
        Assert.DoesNotContain(store.ReadSyslogBatch(changed), e => e.EventId == id);
        Assert.Contains(store.ReadSyslogBatch(changed), e => e.Activity.EventCode == "syslog.tls.unverified" && e.Activity.Severity == 4);
        var disabled = store.SaveSyslogSettings(changed with { Enabled = false }, "operator", cookie);
        Assert.Empty(store.ReadSyslogBatch(disabled));
        var resumed = store.SaveSyslogSettings(settings with { Revision = disabled.Revision }, "operator", cookie);
        Assert.True(store.CompleteSyslog(resumed, queued, "written"));
        Assert.False(store.CompleteSyslog(resumed, queued, "written"));
        Assert.Equal("written", store.GetSyslogStatus().LastStage);
    }

    [Fact]
    public void ProjectionRollsBackWithAuditButOutboxCapacityNeverRejectsTheAudit()
    {
        using var capture = Configured();
        var (store, cookie, settings) = capture;
        var audit = store.ListAudit().Items.Single(a => a.Action == "syslog.enabled");
        var item = store.ReadSyslogBatch(settings).Single(a => a.Activity.EventCode == "syslog.enabled");
        Assert.Equal(audit.Id, item.EventId);
        using var db = Open(Path.Combine(store.DataDirectory, "vpn.sqlite3"));
        using var outbound = Open(Path.Combine(store.DataDirectory, "vpn-syslog.sqlite3"));
        Sql(outbound, "UPDATE syslog_delivery_state SET queued_bytes=60000000");
        store.RecordAudit("operator", "user.reset-password", "private free text", cookie);
        capture.Flush();
        Assert.Contains(store.ListAudit().Items, a => a.Action == "user.reset-password");
        Assert.Equal(1, store.GetSyslogStatus().Dropped[5]);
        Assert.NotNull(store.QueueSyslog(new("vpn-auth", "auth.lock", 4)));
        Sql(db, "CREATE TRIGGER reject_config_audit BEFORE INSERT ON audit WHEN NEW.action='syslog.changed' BEGIN SELECT RAISE(ABORT,'test'); END;");
        Assert.Throws<SqliteException>(() => store.SaveSyslogSettings(settings with { Host = "another.example" }, "operator", cookie));
        Assert.Equal(settings, store.GetSyslogSettings());
        Sql(outbound, "CREATE TRIGGER reject_outbox BEFORE INSERT ON syslog_outbox BEGIN SELECT RAISE(ABORT,'test'); END;");
        store.RecordAudit("operator", "auth.lock", "synthetic", cookie);
        capture.Flush();
        Assert.Contains(store.ListAudit().Items, a => a.Action == "auth.lock");
        Assert.Equal(1, store.GetSyslogStatus().Dropped[4]);
        // 过期的保留副本连同暂停目的地都计入原严重级别，重复读取状态不能重复统计。
        Sql(outbound, "UPDATE syslog_outbox SET occurred_ticks=0");
        Assert.Equal(0, store.GetSyslogStatus().Pending);
        Assert.Equal(2, store.GetSyslogStatus().Dropped[4]);
    }

    [Fact]
    public async Task TwoStoreInstancesQueueAllLevelsWithDistinctIdsAndCaptureSource()
    {
        using var capture = Configured();
        var (store, _, settings) = capture;
        var daemon = new VpnStore(store.DataDirectory, workerId: 2);
        await Task.WhenAll(new[] { store, daemon }.Select(s => Task.Run(() =>
        {
            for (int severity = 0; severity < 8; severity++)
                Assert.NotNull(s.QueueSyslog(new("vpn-storage", "storage.test", severity)));
        })));
        var batch = store.ReadSyslogBatch(settings).Where(e => e.Activity.EventCode == "storage.test").ToArray();
        Assert.Equal(16, batch.Select(e => e.EventId).Distinct().Count());
        Assert.All(batch.GroupBy(e => e.Activity.Severity), g => Assert.Equal(2, g.Count()));
        Assert.All(batch, e => Assert.True(e.MachineName == Environment.MachineName && e.ProcessId == Environment.ProcessId));
    }

    [Fact]
    public void LockAndUnlockProjectionHidesDigestAndUsesStableAuditIds()
    {
        using var capture = Configured();
        var (store, _, settings) = capture;
        for (int i = 0; i < 8; i++) Assert.Null(store.LoginAdmin("operator", "invalid-synthetic", "192.0.2.17"));
        using var db = Open(Path.Combine(store.DataDirectory, "vpn.sqlite3"));
        Sql(db, "UPDATE auth_failures SET expires_utc='2000-01-01' WHERE attempts>=8");
        store.PruneExpired(DateTimeOffset.UtcNow, 90, 180);
        capture.Flush();
        var batch = store.ReadSyslogBatch(settings);
        var locked = Assert.Single(batch, e => e.Activity.EventCode == "auth.lock");
        var unlocked = Assert.Single(batch, e => e.Activity.EventCode == "auth.unlock.expired");
        Assert.Equal(4, locked.Activity.Severity);
        Assert.Equal(5, unlocked.Activity.Severity);
        Assert.Equal("account", locked.Activity.Fields!["scope"]);
        Assert.DoesNotContain(locked.Activity.Fields.Values, v => v.Contains("name:", StringComparison.Ordinal));
        Assert.Equal(locked.EventId, Assert.Single(store.ListAudit().Items, e => e.Action == "auth.lock").Id);
        Assert.Equal(8, batch.Count(e => e.Activity.EventCode == "admin.login.denied" && e.Activity.Severity == 4));
    }

    [Fact]
    public void DropsAndRecoveryAreSingleEventsAndFailureIsNotARetry()
    {
        using var capture = Configured();
        var (store, _, settings) = capture;
        store.RecordSyslogDrops(7, 4);
        var warning = Assert.Single(store.ReadSyslogBatch(settings), x => x.Activity.EventCode == "syslog.dropping");
        Assert.Equal(4, warning.Activity.Severity);
        store.FailSyslog(settings, warning, "SYSLOG_FAILURE");
        Assert.True(store.CompleteSyslog(settings, warning, "written"));
        store.RecordSyslogDrops(7, 3);
        Assert.DoesNotContain(store.ReadSyslogBatch(settings), x => x.Activity.EventCode == "syslog.dropping");
        using var db = Open(Path.Combine(store.DataDirectory, "vpn-syslog.sqlite3"));
        Sql(db, $"UPDATE syslog_delivery_state SET drop_latest={DateTimeOffset.UtcNow.AddMinutes(-2).UtcTicks}");
        var recovered = Assert.Single(store.ReadSyslogBatch(settings), x => x.Activity.EventCode == "syslog.drops.recovered");
        Assert.Equal("7", recovered.Activity.Fields!["count"]);
        Assert.Equal(5, recovered.Activity.Severity);
        store.FailSyslog(settings, recovered, "SYSLOG_FAILURE");
        Assert.True(store.CompleteSyslog(settings, recovered, "written"));
        store.RecordSyslogTestFailure(settings, "SYSLOG_TEST_FAILED");
        Assert.Equal(0, store.GetSyslogStatus().Retries);
        var regular = Assert.Single(store.ReadSyslogBatch(settings));
        store.BeginSyslogAttempt(settings, regular);
        store.FailSyslog(settings, regular, "SYSLOG_FAILURE");
        store.BeginSyslogAttempt(settings, regular);
        store.FailSyslog(settings, regular, "SYSLOG_FAILURE");
        Assert.Equal(1, store.GetSyslogStatus().Retries);
        Assert.Equal(2, store.GetSyslogStatus().ConsecutiveFailures);
        store.RecordSyslogTestSuccess(settings, "written");
        Assert.Equal("SYSLOG_FAILURE", store.GetSyslogStatus().LastErrorCode);
        // 单独的人工测试成功不能抹掉待重试的后台故障；进程重启后确认同一消息再出恢复摘要。
        var reopened = new VpnStore(store.DataDirectory);
        Assert.True(reopened.CompleteSyslog(settings, regular, "written"));
        Assert.Null(store.GetSyslogStatus().LastErrorCode);
        Assert.Equal(0, store.GetSyslogStatus().ConsecutiveFailures);
        Assert.DoesNotContain(store.ReadSyslogBatch(settings), x => x.Activity.EventCode.StartsWith("syslog.drop", StringComparison.Ordinal));
        var transportRecovery = Assert.Single(store.ReadSyslogBatch(settings));
        Assert.Equal("syslog.recovered", transportRecovery.Activity.EventCode);
        Assert.Equal(5, transportRecovery.Activity.Severity);
        Assert.Equal("2", transportRecovery.Activity.Fields!["count"]);
        Assert.True(DateTimeOffset.Parse(transportRecovery.Activity.Fields["startedAt"]) <=
            DateTimeOffset.Parse(transportRecovery.Activity.Fields["endedAt"]));
        store.FailSyslog(settings, transportRecovery, "SYSLOG_FAILURE");
        Assert.True(store.CompleteSyslog(settings, transportRecovery, "written"));
        Assert.Empty(store.ReadSyslogBatch(settings));
    }

    [Fact]
    public void BrokenOutboxAndDropCountersStillAllowLocalWritesAndReliableAudit()
    {
        using var capture = Configured();
        var (store, cookie, _) = capture;
        using var db = Open(Path.Combine(store.DataDirectory, "vpn-syslog.sqlite3"));
        Sql(db, """
            CREATE TRIGGER bad_outbox BEFORE INSERT ON syslog_outbox BEGIN SELECT RAISE(ABORT,'test projection failure'); END;
            CREATE TRIGGER bad_counters BEFORE UPDATE ON syslog_delivery_state BEGIN SELECT RAISE(ABORT,'test counter failure'); END;
            """);
        var previous = store.GetSettings()!;
        var updated = store.UpdateSettings(new(previous.Title, 444, previous.Revision), "operator", cookie);
        Assert.Equal(444, updated.VpnPort);
        Assert.Contains(store.ListAudit().Items, a => a.Action == "settings.update");
    }

    [Fact]
    public async Task ABlockedLogSinkAndAFullQueueCannotHoldBusinessTransactions()
    {
        using var capture = Configured();
        var (store, cookie, _) = capture;
        var group = store.SaveGroup(null, new("team","10.33.0.0/24",[],[],["10.33.1.0/24"],60,false,1300,true), "operator", cookie);
        var user = store.SaveUser(null,new("engineer","User",true,[group.Id],Convert.ToHexString(RandomNumberGenerator.GetBytes(18))),"operator",cookie);
        var session = new TunnelSessionInfo("1001",user.Id,user.Username,group.Name,"10.33.0.2","192.0.2.7",DateTimeOffset.UtcNow,16,32);
        capture.Flush();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim(false);
        long dropped = 0;
        var blocked = new BufferedSyslogActivities(_ =>
        {
            entered.TrySetResult();
            release.Wait();
        }, (_, count) => Interlocked.Add(ref dropped, count), capacity: 2);
        store.AttachSyslogPublisher(blocked);
        try
        {
            await Task.Run(() => store.RecordAudit("operator", "user.update", "100", cookie)).WaitAsync(TimeSpan.FromSeconds(3));
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            var settings = store.GetSettings()!;
            await Task.Run(() =>
            {
                for (int i = 0; i < 6; i++)
                    store.RecordAudit("operator", "user.update", "100", cookie);
                store.UpdateSettings(new(settings.Title, 444, settings.Revision), "operator", cookie);
                Assert.Null(store.LoginAdmin("operator","synthetic-wrong","192.0.2.7"));
                store.StartTunnel(session,group.Revision);
                store.EndTunnel(session,"client-disconnected");
            }).WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(7, store.ListAudit().Items.Count(a => a.Action == "user.update"));
            Assert.Equal(444, store.GetSettings()!.VpnPort);
            Assert.Contains(store.ListAudit().Items,a=>a.Action=="admin.login.denied");
            Assert.Equal("client-disconnected",Assert.Single(store.ListHistory().Items).Reason);
        }
        finally
        {
            release.Set();
            await blocked.DisposeAsync();
        }
        Assert.True(Interlocked.Read(ref dropped) > 0);
    }

    [Fact]
    public void CompletedAuditInsertFollowedByRollbackNeverPublishesSuccess()
    {
        using var capture = Configured();
        var (store, cookie, settings) = capture;
        using var db = Open(Path.Combine(store.DataDirectory, "vpn.sqlite3"));
        Sql(db, "CREATE TRIGGER reject_snapshot BEFORE INSERT ON policy_versions BEGIN SELECT RAISE(ABORT,'test'); END;");
        Assert.Throws<SqliteException>(() => store.SaveGroup(null, new("team", "10.33.0.0/24", [], [], ["10.33.1.0/24"], 60, false, 1300, true), "operator", cookie));
        capture.Flush();
        Assert.Empty(store.ListGroups().Items);
        Assert.DoesNotContain(store.ListAudit().Items, a => a.Action == "group.create");
        Assert.DoesNotContain(store.ReadSyslogBatch(settings), e => e.Activity.EventCode == "group.create");
    }

    [Fact]
    public void SessionAndLeaseClosuresAreIdempotentAndKeepFreeTextLocal()
    {
        using var capture = Configured();
        var (store, cookie, settings) = capture;
        var group = store.SaveGroup(null, new("team", "10.33.0.0/24", [], [], ["10.33.1.0/24"], 60, false, 1300, true), "operator", cookie);
        var user = store.SaveUser(null, new("engineer", "User", true, [group.Id], Convert.ToHexString(RandomNumberGenerator.GetBytes(18))), "operator", cookie);
        var session = new TunnelSessionInfo("1001", user.Id, user.Username, group.Name, "10.33.0.2", "192.0.2.1", DateTimeOffset.UtcNow, 128, 256);
        store.StartTunnel(session, group.Revision);
        store.EndTunnel(session, "admin: synthetic-free-text");
        store.EndTunnel(session, "admin: synthetic-free-text");
        store.StartTunnel(session with { Id = "1002" }, group.Revision);
        store.RecoverTunnels();
        store.RecoverTunnels();
        capture.Flush();
        var events = store.ReadSyslogBatch(settings);
        var closed = Assert.Single(events, e => e.Activity.EventCode == "session.disconnected");
        Assert.Equal(5, closed.Activity.Severity);
        Assert.Equal("admin-disconnect", closed.Activity.Fields!["reasonCode"]);
        Assert.Equal("128", closed.Activity.Fields["rxBytes"]);
        Assert.Equal("256", closed.Activity.Fields["txBytes"]);
        Assert.Single(events, e => e.Activity.EventCode == "lease.released");
        Assert.Equal(2, events.Count(e => e.Activity.EventCode == "lease.allocated"));
        Assert.Equal(4, Assert.Single(events, e => e.Activity.EventCode == "lease.recovered").Activity.Severity);
        Assert.DoesNotContain(events.SelectMany(e => e.Activity.Fields!.Values), v => v.Contains("synthetic-free-text", StringComparison.Ordinal));
    }
}
