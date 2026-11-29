using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class RecentSendDiagnosticsTests
{
    [Fact]
    public void OnlyRetainsLatestSummariesAndExpiresThemIndividually()
    {
        var time = new Clock();
        var summaries = new RecentSendDiagnostics(time);
        var row = new TunnelSessionInfo("1", "2", "test", "group", "192.0.2.1", "192.0.2.2",
            DateTimeOffset.UnixEpoch, 10, 20) { SendDiagnostics = new(0, 7, 1, 25, 0.1, 0.5) };
        for (int id = 1; id <= RecentSendDiagnostics.Capacity; id++)
            summaries.Record(row with { Id = id.ToString() });
        time.Elapsed = TimeSpan.FromMinutes(1);
        summaries.Record(row with { Id = "latest" });
        var items = summaries.Read();
        Assert.Equal(RecentSendDiagnostics.Capacity, items.Length);
        Assert.Equal("latest", items[0].SessionId);
        Assert.Equal("2", items[^1].SessionId);
        Assert.Equal(row.SendDiagnostics, items[0].SendDiagnostics);
        Assert.Equal(20, items[0].BytesSent);

        time.Elapsed = RecentSendDiagnostics.Retention;
        summaries.Prune();
        Assert.Equal("latest", Assert.Single(summaries.Read()).SessionId);
        time.Elapsed += TimeSpan.FromMinutes(1);
        Assert.Empty(summaries.Read());
    }

    private sealed class Clock : TimeProvider
    {
        internal TimeSpan Elapsed;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Elapsed.Ticks;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch + Elapsed;
    }
}
