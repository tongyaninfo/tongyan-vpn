using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class SyslogDatabaseIsolationTests
{
    private static VpnStore NewStore() =>
        new(Directory.CreateTempSubdirectory("vpn-syslog-isolation-").FullName);

    private static SqliteConnection Connect(VpnStore store, string name)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(store.DataDirectory, name), Pooling = false
        }.ToString());
        db.Open();
        return db;
    }

    private static long Scalar(SqliteConnection db, string sql)
    {
        using var command = db.CreateCommand();
        command.CommandText = sql;
        return (long)command.ExecuteScalar()!;
    }

    private static (string Password, string Cookie, SyslogSettings Target) Configure(VpnStore store)
    {
        store.Migrate();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        store.Setup(new("Test", 1443, "operator", password));
        string cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
        var target = store.SaveSyslogSettings(store.GetSyslogSettings() with
            { Enabled = true, Protocol = "tcp", Host = "collector.example.test", Port = 514 }, "operator", cookie);
        return (password, cookie, target);
    }

    [Fact]
    public async Task ConcurrentSidecarInitializationCreatesOnlyTheTwoQueueTablesInTheirOwnDatabase()
    {
        var store = NewStore();
        store.Migrate();
        await Task.WhenAll(Enumerable.Range(0, 6).Select(i => Task.Run(() =>
            new VpnStore(store.DataDirectory, (ushort)(i + 1)).GetSyslogStatus())));
        using var main = Connect(store, "vpn.sqlite3");
        using var side = Connect(store, "vpn-syslog.sqlite3");
        Assert.Equal(1, Scalar(main, "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name LIKE 'syslog_%'"));
        Assert.Equal(1, Scalar(main, "SELECT COUNT(*) FROM syslog_settings WHERE enabled=0"));
        Assert.Equal(2, Scalar(side, "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name IN ('syslog_delivery_state','syslog_outbox')"));
        Assert.NotEqual(Scalar(main, "PRAGMA application_id"), Scalar(side, "PRAGMA application_id"));
    }

    [Fact]
    public async Task BusinessTransactionsCompleteWhileThePhysicalOutboxWriterIsLocked()
    {
        var store = NewStore();
        var (password, cookie, settings) = Configure(store);
        var group = store.SaveGroup(null, new("test-group", "10.1.0.0/24", [], [], ["10.2.0.0/24"],
            60, false, 1300, true), "operator", cookie);
        var user = store.SaveUser(null, new("vpn-user", "User", true, [group.Id], password), "operator", cookie);
        store.GetSyslogStatus();
        var attempted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var publisher = new BufferedSyslogActivities(activity =>
        {
            attempted.TrySetResult();
            store.QueueSyslog(activity);
        }, store.RecordSyslogDrops);
        store.AttachSyslogPublisher(publisher);
        using var db = Connect(store, "vpn-syslog.sqlite3");
        using var blocked = db.BeginTransaction(deferred: false);
        publisher.Publish(new("vpn-api", "synthetic.activity", 5));
        await attempted.Task.WaitAsync(TimeSpan.FromSeconds(3));
        // 锁在断言完成后才释放；登录、建立/终结会话、可靠审计和配置提交都必须先完成。
        await Task.Run(() =>
        {
            Assert.NotNull(store.AuthenticateVpn(user.Username, password, group.Name, "192.0.2.9"));
            var session = new TunnelSessionInfo("9001", user.Id, user.Username, group.Name,
                "10.1.0.2", "192.0.2.9", DateTimeOffset.UtcNow, 32, 64);
            store.StartTunnel(session, group.Revision);
            store.EndTunnel(session, "client-disconnected");
            store.RecordAudit("operator", "user.update", "test", cookie);
            store.SaveSyslogSettings(settings with { Enabled = false }, "operator", cookie);
            Assert.Equal("client-disconnected", Assert.Single(store.ListHistory().Items).Reason);
            Assert.Contains(store.ListAudit().Items, x => x.Action == "syslog.disabled");
        }).WaitAsync(TimeSpan.FromSeconds(3));
        blocked.Rollback();
    }

    [Fact]
    public async Task QueueInsertionFailureCountersAndCompletionDoNotAcquireABusinessWriteLock()
    {
        var store = NewStore();
        var (_, _, target) = Configure(store);
        using var main = Connect(store, "vpn.sqlite3");
        using var blocked = main.BeginTransaction(deferred: false);
        await Task.Run(() =>
        {
            var duplicate = new SyslogActivity("vpn-api", "synthetic.audit", 5) { OriginId = 9102 };
            Assert.Equal("9102", store.QueueSyslog(duplicate));
            store.QueueSyslogBatch([duplicate, duplicate]);
            var item = Assert.Single(store.ReadSyslogBatch(target));
            Assert.Equal("9102", item.EventId);
            store.FailSyslog(target, item, "SYSLOG_TIMEOUT");
            store.BeginSyslogAttempt(target, item);
            store.RecordSyslogDrops(7, 2);
            Assert.True(store.CompleteSyslog(target, item, "local-write"));
            store.PruneSyslog();
            var status = store.GetSyslogStatus();
            Assert.Equal("local-write", status.LastStage);
            Assert.Equal(2, status.Dropped[7]);
            Assert.Equal(1, status.Retries);
        }).WaitAsync(TimeSpan.FromSeconds(3));
        blocked.Rollback();
    }

    [Fact]
    public async Task AnUnopenableSidecarDoesNotPreventStartupLoginOrReliableAudit()
    {
        var store = NewStore();
        // 目录占住预期文件路径，普通与提升权限的测试进程都会得到可重复的打开失败。
        Directory.CreateDirectory(Path.Combine(store.DataDirectory, "vpn-syslog.sqlite3"));
        var (password, cookie, settings) = Configure(store);
        var failure = Record.Exception(() => store.GetSyslogStatus());
        Assert.True(failure is IOException or UnauthorizedAccessException or SqliteException);
        var failedWrites = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var publisher = new BufferedSyslogActivities(item => store.QueueSyslog(item),
            (_, _) => failedWrites.TrySetResult());
        store.AttachSyslogPublisher(publisher);
        Assert.NotNull(store.LoginAdmin("operator", password, "local"));
        store.RecordAudit("operator", "user.update", "test", cookie);
        await failedWrites.Task.WaitAsync(TimeSpan.FromSeconds(3));
        store.SaveSyslogSettings(settings with { Enabled = false }, "operator", cookie);
        Assert.Contains(store.ListAudit().Items, x => x.Action == "user.update");
    }

    [Fact]
    public void RestoredBusinessDatabaseStartsWithoutItsOldSidecarAndKeepsItsAudit()
    {
        var original = NewStore();
        var (password, cookie, _) = Configure(original);
        original.RecordAudit("operator", "user.update", "test", cookie);
        Assert.NotNull(original.QueueSyslog(new("vpn-api", "synthetic.activity", 6)));
        // 只将业务库的一致快照放进全新隔离目录，模拟恢复时缺少原侧库，不删除任何文件。
        var restored = NewStore();
        using (var source = Connect(original, "vpn.sqlite3"))
        using (var target = Connect(restored, "vpn.sqlite3"))
            source.BackupDatabase(target);
        restored.Migrate();
        Assert.False(File.Exists(Path.Combine(restored.DataDirectory, "vpn-syslog.sqlite3")));
        Assert.NotNull(restored.LoginAdmin("operator", password, "local"));
        Assert.Contains(restored.ListAudit().Items, x => x.Action == "user.update");
        var status = restored.GetSyslogStatus();
        Assert.True(status.Enabled);
        Assert.Equal(0, status.Pending);
        Assert.Equal(1, original.GetSyslogStatus().Pending);
    }

    [Fact]
    public void ForeignSidecarIsRejectedWithoutTouchingItsSchemaOrTheBusinessDatabase()
    {
        var store = NewStore();
        using var foreign = Connect(store, "vpn-syslog.sqlite3");
        using (var command = foreign.CreateCommand())
        {
            command.CommandText = "CREATE TABLE marker(id INTEGER PRIMARY KEY); INSERT INTO marker VALUES(23)";
            command.ExecuteNonQuery();
        }
        var (password, _, _) = Configure(store);
        Assert.Throws<InvalidDataException>(() => store.GetSyslogStatus());
        Assert.Equal(23, Scalar(foreign, "SELECT id FROM marker"));
        Assert.Equal(0, Scalar(foreign, "PRAGMA application_id"));
        Assert.NotNull(store.LoginAdmin("operator", password, "local"));
    }
}
