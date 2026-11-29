using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class SecurityStoreTests
{
    private const string Source = "192.0.2.10";
    private const string OtherSource = "2001:db8::10";
    private const string RawTarget = "/unrecognized?token=synthetic-value#sent-fragment";
    private const string Actor = "security-operator";
    private readonly VpnStore store = new(Directory.CreateTempSubdirectory("vpn-security-store-").FullName);

    private string ConfigureAdmin()
    {
        store.Migrate();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
        store.Setup(new("Security fixture", 443, Actor, password));
        return store.LoginAdmin(Actor, password, "local")!.Cookie;
    }

    private SecurityEventInput Event(DateTimeOffset at, string? source = Source, int revision = 1,
        string? generation = null, string reason = SecurityReasons.UnsupportedRequest, string? target = RawTarget) =>
        new(new(store.NewSecurityEventId(), at, source, "vpn-tls", reason, target, true), revision, generation);

    private SqliteConnection Open()
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(store.DataDirectory, "vpn.sqlite3"),
            Pooling = false
        }.ToString());
        db.Open();
        return db;
    }

    private static object? Sql(SqliteConnection db, string sql)
    {
        using var command = db.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    [Fact]
    public void RollingWindowUsesExactCanonicalSourceAndDeduplicatesEvents()
    {
        store.Migrate();
        var firstAt = DateTimeOffset.UtcNow.AddMinutes(-4);
        var first = Event(firstAt);
        var second = Event(firstAt.AddSeconds(1), "::ffff:192.0.2.10");
        var third = Event(firstAt.AddSeconds(2));
        var fourth = Event(firstAt.AddSeconds(3));
        var other = Event(firstAt.AddSeconds(3), "2001:0DB8:0:0:0:0:0:0010");
        var unverifiable = Event(firstAt.AddSeconds(3), null);
        var diagnostic = Event(firstAt.AddSeconds(3), reason: SecurityReasons.TlsHandshakeFailed, target: null);
        Assert.False(store.WriteSecurityEvents([first, second, third, fourth, first, other, unverifiable, diagnostic],
            firstAt.AddSeconds(3)));
        Assert.Empty(store.ListSecurityBans(null, 1, 50).Items);
        Assert.Equal(7, store.ListSecurityEvents(null, 1, 50).Total);

        // 到达首条事件的窗口边界。该事件已过期，当前来源只累计四次。
        var boundary = firstAt.AddSeconds(120);
        var fifth = Event(boundary);
        Assert.False(store.WriteSecurityEvents([fifth], boundary));
        Assert.Empty(store.ReadSecurityState().ActiveBans);
        var trigger = Event(boundary);
        Assert.True(store.WriteSecurityEvents([trigger], boundary));
        Assert.False(store.WriteSecurityEvents([trigger], boundary));

        var ban = Assert.Single(store.ListSecurityBans("::ffff:c000:20a", 1, 1).Items);
        Assert.Equal((Source, boundary, 5, trigger.Event.Id), (ban.SourceIp, ban.BannedAt, ban.TriggerCount, ban.TriggerEventId));
        Assert.Empty(store.ListSecurityBans(OtherSource, 1, 1).Items);
        var page = store.ListSecurityEvents("::FFFF:192.0.2.10", 2, 2);
        Assert.Equal(7, page.Total);
        Assert.Equal(new[] { diagnostic.Event.Id, fourth.Event.Id }, page.Items.Select(row => row.Id));
        Assert.False(page.Items[0].CountsForBan);
        Assert.Null(page.Items[0].RequestTarget);
        Assert.Equal(RawTarget, page.Items[1].RequestTarget);
        Assert.Equal(OtherSource, Assert.Single(store.ListSecurityEvents("2001:db8::0010", 1, 1).Items).SourceIp);
        Assert.False(Assert.Single(store.ListSecurityEvents(null, 1, 50).Items, row => row.SourceIp == null).CountsForBan);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.ListSecurityEvents("192.0.2", 1, 50)).Status);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.ListSecurityBans("2001:db8::/64", 1, 50)).Status);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.ListSecurityEvents(null, 1, 101)).Status);
    }

    [Fact]
    public void RestartRecoversWindowAndBanAndReleaseGrantsANewGeneration()
    {
        var cookie = ConfigureAdmin();
        var rule = store.SaveSecurityRule(new(120, 2, 1), Actor, cookie);
        var now = DateTimeOffset.UtcNow.AddSeconds(-5);
        var first = Event(now, revision: rule.Revision);
        Assert.False(store.WriteSecurityEvents([first], now));

        var reopened = new VpnStore(store.DataDirectory, workerId: 2);
        reopened.Migrate();
        var trigger = Event(now.AddSeconds(1), revision: rule.Revision);
        Assert.True(reopened.WriteSecurityEvents([trigger], now.AddSeconds(1)));
        var ban = Assert.Single(reopened.ListSecurityBans(null, 1, 20).Items);
        Assert.Equal(trigger.Event.Id, ban.TriggerEventId);
        Assert.Equal(ban.Id, new VpnStore(store.DataDirectory).ReadSecurityState().ActiveBans[Source]);

        // 模拟解封前排队但延迟入库的事件。即使其时间戳较晚，也保持解除前的世代。
        var lateAt = DateTimeOffset.UtcNow.AddSeconds(2);
        var oldPending = Event(lateAt, revision: rule.Revision);
        var released = store.ReleaseSecurityBan(ban.Id, Actor, cookie);
        var state = reopened.ReadSecurityState();
        Assert.Equal(released, state.BanGeneration);
        Assert.Empty(state.ActiveBans);
        Assert.Equal(ban.Id, state.ReleaseGenerations[Source]);
        Assert.False(reopened.WriteSecurityEvents([first, trigger, oldPending], lateAt));
        var oldRow = Assert.Single(reopened.ListSecurityEvents(Source, 1, 20).Items, item => item.Id == oldPending.Event.Id);
        Assert.False(oldRow.CountsForBan);

        Assert.False(reopened.WriteSecurityEvents([Event(lateAt, revision: rule.Revision, generation: ban.Id)], lateAt));
        Assert.True(reopened.WriteSecurityEvents([Event(lateAt, revision: rule.Revision, generation: ban.Id)], lateAt));
        var newBan = Assert.Single(reopened.ListSecurityBans(null, 1, 20).Items);
        Assert.NotEqual(ban.Id, newBan.Id);
        Assert.Equal(2, newBan.TriggerCount);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.ReleaseSecurityBan(ban.Id, Actor, cookie)).Status);
        Assert.Equal(newBan.Id, reopened.ReadSecurityState().ActiveBans[Source]);
        var audit = Assert.Single(store.ListAudit().Items, row => row.Action == "security.ban.release");
        Assert.Equal(Actor, audit.Actor);
        Assert.Contains(ban.Id, audit.Target);
        Assert.Contains(Source, audit.Target);
    }

    [Fact]
    public void RevisionAuthorizationAndReliableAuditProtectRuleAndBanChanges()
    {
        var cookie = ConfigureAdmin();
        var now = DateTimeOffset.UtcNow.AddSeconds(-5);
        Assert.False(store.WriteSecurityEvents([Event(now), Event(now)], now));
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveSecurityRule(new(0, 3, 1), Actor, cookie)).Status);
        Assert.Equal(403, Assert.Throws<StoreFault>(() => store.SaveSecurityRule(new(90, 3, 1), Actor, "invalid-cookie")).Status);
        var saved = store.SaveSecurityRule(new(90, 3, 1), Actor, cookie);
        Assert.Equal(new SecurityRule(90, 3, 2), saved);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.SaveSecurityRule(new(120, 1, 1), Actor, cookie)).Status);
        Assert.False(store.WriteSecurityEvents([Event(now)], now));
        Assert.Empty(store.ReadSecurityState().ActiveBans);
        var trigger = Event(now, revision: saved.Revision);
        Assert.True(store.WriteSecurityEvents([trigger], now));
        var ban = Assert.Single(store.ListSecurityBans(null, 1, 20).Items);
        Assert.Equal((trigger.Event.Id, 3), (ban.TriggerEventId, ban.TriggerCount));
        Assert.Equal(403, Assert.Throws<StoreFault>(() => store.ReleaseSecurityBan(ban.Id, Actor, "invalid-cookie")).Status);

        using var db = Open();
        Sql(db, """
            CREATE TRIGGER reject_security_changes BEFORE INSERT ON audit WHEN NEW.action GLOB 'security.*'
            BEGIN SELECT RAISE(ABORT,'fixture'); END
            """);
        Assert.Throws<SqliteException>(() => store.SaveSecurityRule(new(60, 2, saved.Revision), Actor, cookie));
        Assert.Throws<SqliteException>(() => store.ReleaseSecurityBan(ban.Id, Actor, cookie));
        Assert.Equal(saved, store.GetSecurityRule());
        Assert.Equal(ban.Id, Assert.Single(store.ListSecurityBans(null, 1, 20).Items).Id);
        Assert.False(store.WriteSecurityEvents([Event(now, OtherSource, saved.Revision), Event(now, OtherSource, saved.Revision)], now));
        var next = Event(now, OtherSource, saved.Revision);
        Assert.Throws<SqliteException>(() => store.WriteSecurityEvents([next], now));
        Assert.Equal(2, store.ListSecurityEvents(OtherSource, 1, 20).Total);
        Assert.Empty(store.ListSecurityBans(OtherSource, 1, 20).Items);
        Assert.All(store.ListAudit().Items, entry => Assert.DoesNotContain("synthetic-value", entry.Target));
    }

    [Fact]
    public void RetentionKeepsActiveTriggerEvidenceWithoutRawTargetAndRejectsExpiredReplay()
    {
        var cookie = ConfigureAdmin();
        var rule = store.SaveSecurityRule(new(120, 1, 1), Actor, cookie);
        var now = DateTimeOffset.UtcNow.AddSeconds(-5);
        var active = Event(now, revision: rule.Revision);
        var toRelease = Event(now, OtherSource, rule.Revision);
        Assert.True(store.WriteSecurityEvents([active, toRelease], now));
        var ban = Assert.Single(store.ListSecurityBans(OtherSource, 1, 20).Items);
        store.ReleaseSecurityBan(ban.Id, Actor, cookie);
        Assert.Equal(RawTarget, Assert.Single(store.ListSecurityEvents(Source, 1, 20).Items).RequestTarget);

        var pruned = store.PruneExpiredWithCounts(now.AddDays(31), 90, 180);
        Assert.Equal((1, 1, 1), (pruned.SecurityEvents, pruned.ReleasedSecurityBans, pruned.ArchivedSecurityEvidence));
        Assert.Empty(store.ListSecurityEvents(null, 1, 20).Items);
        Assert.Equal(active.Event.Id, Assert.Single(store.ListSecurityBans(null, 1, 20).Items).TriggerEventId);
        Assert.Empty(store.ReadSecurityState().ReleaseGenerations);
        Assert.False(store.WriteSecurityEvents([active, toRelease], now));
        using var db = Open();
        Assert.Equal(1L, Sql(db, "SELECT count(*) FROM security_events"));
        Assert.Equal(1L, Sql(db, "SELECT count(*) FROM security_events WHERE request_target IS NULL"));
        Assert.Equal(1L, Sql(db, "SELECT count(*) FROM security_bans"));
    }
}
