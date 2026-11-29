using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class SessionAuditStoreTests
{
    private static readonly DateTimeOffset Minute = new(2026, 1, 15, 8, 0, 0, TimeSpan.Zero);

    private readonly VpnStore store = new(Directory.CreateTempSubdirectory("vpn-session-audit-").FullName);

    private SqliteConnection Open()
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(store.DataDirectory, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        return db;
    }

    private static object? Sql(SqliteConnection db, string sql)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        return cmd.ExecuteScalar();
    }

    private void Seed()
    {
        store.Migrate();
        using var db = Open();
        Sql(db, """
            INSERT INTO tunnel_history(id,user_id,username,group_name,address,remote_address,started_utc,rx,tx,audit_state)
            VALUES('100','7','name','staff','192.0.2.10','203.0.113.1','2026-01-01T00:00:00.0000000Z',0,0,'collecting'),
                  ('101','7','name','ops','192.0.2.11','203.0.113.1','2026-01-01T00:00:00.0000000Z',0,0,'collecting'),
                  ('102','8','older','ops','192.0.2.12','203.0.113.1','2026-01-01T00:00:00.0000000Z',0,0,'uncollected');
            """);
    }

    private static SessionResourceSlice Slice(string id, string target, DateTimeOffset minute, int packets) =>
        new(id, minute, target, minute.AddSeconds(1), minute.AddSeconds(25), packets, 100 * packets);

    [Fact]
    public async Task RetriesAreAtomicAndQueryGroupsBySessionAndDistinctTarget()
    {
        Seed();
        var rows = new[] {
            Slice("100", "192.0.2.80", Minute, 3), Slice("100", "192.0.2.80", Minute.AddMinutes(1), 1),
            Slice("101", "192.0.2.80", Minute, 9), Slice("101", "192.0.2.81", Minute.AddMinutes(2), 2)
        };
        var batch = new SessionAuditBatch("100", 1, rows[..2]);
        await Task.WhenAll(Task.Run(() => store.WriteSessionAuditBatch(batch)), Task.Run(() => store.WriteSessionAuditBatch(batch)));
        store.WriteSessionAuditBatch(new("101", 1, rows[2..]));
        store.WriteSessionAuditBatch(new("100", 2, [rows[0]]));
        // 越序、跨会话及非法片段不得推进确认序号。事务保证前一行的累加也随之回滚。
        Assert.Throws<InvalidOperationException>(() => store.WriteSessionAuditBatch(new("100", 4, [])));
        Assert.Throws<ArgumentException>(() => store.WriteSessionAuditBatch(new("100", 3,
            [rows[0], rows[2]])));
        Assert.Throws<ArgumentException>(() => store.WriteSessionAuditBatch(new("100", 3,
            [rows[0], rows[0] with { TargetIp = "192.0.2.1000" }])));
        store.WriteSessionAuditBatch(new("100", 3, [], HasGap: true));
        var first = store.QuerySessionResources("100", new(), 1, 20);
        Assert.Equal("partial", first.Session.AuditState);
        var ip = Assert.Single(first.Resources.Items);
        Assert.Equal(7, ip.Packets);
        Assert.Equal(700, ip.Bytes);
        Assert.Equal(Minute.AddMinutes(1).AddSeconds(25), ip.LastSeenUtc);
        Assert.Equal(1, first.Session.TargetCount);
        var second = store.QuerySessionResources("101", new(To: Minute.AddMinutes(2)), 1, 20);
        Assert.Equal(9, Assert.Single(second.Resources.Items).Packets);
        var filtered = new SessionAuditFilter(UserId: "7", Username: "nam", GroupName: "ops", RemoteAddress: "203.0.113.1",
            TargetIp: "192.0.2.81", From: Minute.AddMinutes(2), To: Minute.AddMinutes(3));
        Assert.Equal("101", Assert.Single(store.QuerySessionAudits(filtered, 1, 20).Items).Id);
        Assert.Equal(1, Assert.Single(store.QuerySessionAuditAccounts(filtered, 1, 20).Items).SessionCount);
        Assert.Equal(2, Assert.Single(store.QuerySessionAuditAccounts(new(UserId: "7"), 1, 20).Items).SessionCount);
        Assert.Null(store.QuerySessionResources("102", new(), 1, 20).Session.TargetCount);
        store.RecoverTunnels();
        store.WriteSessionAuditBatch(new("100", 4, [rows[0]]));
        var afterCrash = store.QuerySessionResources("100", new(), 1, 20);
        Assert.Equal("partial", afterCrash.Session.AuditState);
        Assert.Equal(7, Assert.Single(afterCrash.Resources.Items).Packets);
        Assert.Equal(afterCrash.Session.StartedAt, afterCrash.Session.GapFromUtc);
        Assert.Equal(afterCrash.Session.EndedAt, afterCrash.Session.GapToUtc);
        Assert.Equal("uncollected", store.QuerySessionResources("102", new(), 1, 20).Session.AuditState);
    }

    [Fact]
    public void PrunesOldMinutesWhileSessionRunsAndLateRetryCannotRestoreThem()
    {
        Seed();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
        store.Setup(new("Retention", 443, "operator", password));
        string cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
        var initial = store.GetSessionAuditRetention(7);
        Assert.Equal(7, initial.Days);
        var request = new SessionAuditRetentionRequest(1, initial.Revision, false);
        Assert.Throws<StoreFault>(() => store.SaveSessionAuditRetention(request, 7, "operator", cookie));
        var boundary = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 60 * 60)
            .AddDays(-1).AddMinutes(5);
        var before = boundary.AddMinutes(-10);
        var rows = Enumerable.Range(0, 513).Select(i => Slice("100", $"192.0.{i / 256}.{i % 256}", before, 1)).ToArray();
        var old = new SessionAuditBatch("100", 1, rows);
        store.WriteSessionAuditBatch(old);
        store.WriteSessionAuditBatch(new("100", 2, [Slice("100", "192.0.2.42", boundary, 3)]));
        using var db = Open();
        Sql(db, "UPDATE tunnel_history SET ended_utc='2026-01-07T00:00:00.0000000Z' WHERE id='102'");
        store.SaveSessionAuditRetention(request with { Confirmed = true }, 7, "operator", cookie);
        // 缩短提交即隐藏已过期数据；即使在清理之前立刻延长，历史查询也不能重新公开它。
        var settings = store.GetSessionAuditRetention(90);
        store.SaveSessionAuditRetention(new(30, settings.Revision), 7, "operator", cookie);
        Assert.Equal(514L, Sql(db, "SELECT count(*) FROM session_resources"));
        Assert.Equal(1, store.QuerySessionResources("100", new(), 1, 50).Resources.Total);
        Assert.Throws<StoreFault>(() => store.QuerySessionResources("102", new(), 1, 50));
        var now = boundary.AddDays(1);
        var first = store.PruneExpiredWithCounts(now, 7, 180);
        Assert.Equal(512, first.Resources);
        Assert.True(first.More);
        var page = store.QuerySessionResources("100", new(), 1, 50);
        Assert.Equal(3, Assert.Single(page.Resources.Items).Packets);
        Assert.Equal(1, store.PruneExpiredWithCounts(now, 7, 180).Resources);
        Assert.Equal(0L, Sql(db, "SELECT count(*) FROM tunnel_history WHERE id='102'"));
        store.WriteSessionAuditBatch(old);
        store.PruneExpiredWithCounts(now, 7, 180);
        store.WriteSessionAuditBatch(old with { Sequence = 3 });
        Assert.Equal(1L, Sql(db, "SELECT count(*) FROM session_resources"));
        Assert.Equal(3L, Sql(db, "SELECT audit_sequence FROM tunnel_history WHERE id='100'"));
        Assert.Null(store.QuerySessionResources("100", new(), 1, 50).Session.EndedAt);
        Assert.Contains(store.ListAudit().Items, e => e.Action == "session.retention.update" && e.Actor == "operator");
    }

    [Fact]
    public async Task MigratesV4WithBackupAndKeepsLegacyHistoryUncollected()
    {
        using var db = Open();
        var schema = typeof(VpnStore).Assembly.GetType("Tongyan.Vpn.Storage.Data.Schema")!;
        foreach (string name in new[] { "Initial","SyslogV2","WelcomeBannerV3","TrafficV4" })
            Sql(db, (string)schema.GetField(name)!.GetRawConstantValue()!);
        long appId = (int)schema.GetField("ApplicationId")!.GetRawConstantValue()!;
        Sql(db, $"PRAGMA application_id={appId}; PRAGMA user_version=4;");
        Sql(db, """
            INSERT INTO migration_history VALUES (1,'2026-01-01'),(2,'2026-01-02'),(3,'2026-01-03'),(4,'2026-01-04');
            INSERT INTO tunnel_history(id,user_id,username,group_name,address,remote_address,started_utc,rx,tx)
            VALUES('1','7','legacy','group','192.0.2.14','203.0.113.14','2026-01-01T00:00:00.0000000Z',1,2);
            """);
        await Task.WhenAll(Task.Run(store.Migrate), Task.Run(new VpnStore(store.DataDirectory).Migrate));
        Assert.Equal(17L, Sql(db, "PRAGMA user_version"));
        Assert.Equal(17L, Sql(db, "SELECT count(*) FROM migration_history"));
        Assert.Single(Directory.EnumerateFiles(store.DataDirectory, "vpn-pre-v5-*.sqlite3"));
        var entry = Assert.Single(store.QuerySessionAudits(new(), 1, 10).Items);
        Assert.Equal("legacy", entry.Username);
        Assert.Equal("uncollected", entry.AuditState);
        Assert.Null(entry.TargetCount);
    }
}
