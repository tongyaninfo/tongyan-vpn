using Microsoft.Extensions.Logging;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class ApiActivityLogTests
{
    private sealed class Clock : TimeProvider
    {
        private long seconds;
        public override long TimestampFrequency => 1;
        public override long GetTimestamp() => seconds;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddSeconds(seconds);
        public void Advance(int value) => seconds += value;
    }

    [Fact]
    public async Task FlushReportsOnlyNewOccurrencesAtOriginalTimeWithoutWaitingForAnotherFailure()
    {
        var clock = new Clock();
        List<SyslogActivity> sent = [];
        await using (var buffer = new BufferedSyslogActivities(sent.Add))
        {
            var activity = new ApiActivityLog(buffer, clock);
            activity.Warning("vpn-auth", "auth.csrf");
            clock.Advance(23);
            activity.Warning("vpn-auth", "auth.csrf");
            activity.Warning("vpn-auth", "auth.csrf");
            activity.Flush();
            clock.Advance(37);
            activity.Flush();
            activity.Flush(force: true);
            clock.Advance(70);
            activity.Flush();
            activity.Warning("vpn-auth", "auth.csrf");
            clock.Advance(1);
            activity.Warning("vpn-auth", "auth.csrf");
            activity.Flush(force: true);
            activity.Flush(force: true);
        }
        Assert.Equal(["1", "2", "1", "1"], sent.Select(x => x.Fields!["count"]));
        Assert.Equal([0L, 0L, 130L, 130L], sent.Select(x => x.OccurredAt.ToUnixTimeSeconds()));
        Assert.All(sent, item => Assert.Equal(("vpn-auth", "auth.csrf", 4), (item.AppName, item.EventCode, item.Severity)));
    }

    [Fact]
    public async Task FrameworkCategoriesAndEventNumbersAreSafeAndDoNotCreateUnboundedBuckets()
    {
        const string privateText = "untrusted-field";
        var clock = new Clock();
        List<SyslogActivity> sent = [];
        await using (var buffer = new BufferedSyslogActivities(sent.Add))
        {
            var activity = new ApiActivityLog(buffer, clock);
            using var provider = new SyslogFrameworkProvider(activity);
            var logger = provider.CreateLogger("Microsoft.AspNetCore.Server.Kestrel." + privateText);
            void Log(ILogger instance, int number, LogLevel level) =>
                instance.Log(level, new EventId(number, privateText), privateText, new Exception(privateText),
                    static (_, _) => throw new InvalidOperationException("原始框架消息不应被格式化"));
            for (var id = 20000; id < 21000; id++) Log(logger, id, LogLevel.Warning);
            Log(provider.CreateLogger("Microsoft.Extensions.Hosting.Internal.Host"), 17, LogLevel.Error);
            Log(provider.CreateLogger("Microsoft.AspNetCore.Server.KestrelUnrelated"), 1700, LogLevel.Critical);
            Log(logger, 77, LogLevel.Information);
            clock.Advance(61);
            activity.Flush();
        }
        Assert.Equal(3, sent.Count);
        Assert.Equal(("kestrel", "20000", "1", 4), Values(sent[0]));
        Assert.Equal(("hosting", "17", "1", 3), Values(sent[1]));
        Assert.Equal(("kestrel", "20001", "999", 4), Values(sent[2]));
        Assert.Equal("mixed-event-numbers-first-sample", sent[2].Fields!["scope"]);
        Assert.All(sent, x => Assert.DoesNotContain(privateText, string.Join(",", x.Fields!.Values)));
        static (string, string, string, int) Values(SyslogActivity item) =>
            (item.Fields!["category"], item.Fields["eventNumber"], item.Fields["count"], item.Severity);
    }

    [Fact]
    public async Task AuditAlertRequiresRepeatedDatabaseWideWriteFailuresAndARealCommitToRecover()
    {
        var clock = new Clock();
        List<SyslogActivity> sent = [];
        await using (var buffer = new BufferedSyslogActivities(sent.Add))
        {
            var activity = new ApiActivityLog(buffer, clock);
            for (var i = 0; i < 4; i++)
            {
                activity.AuditWriteFailed(i % 2 == 0 ? 5 : 6);
                clock.Advance(30);
            }
            activity.AuditWriteFailed(8);
            clock.Advance(61); // 单次失败后无活动不能证明持续阻断。
            activity.AuditWriteFailed(13);
            clock.Advance(30);
            activity.AuditWriteFailed(13);
            activity.AuditWriteSucceeded(); // 已有审计实际提交，后续失败应独立计时。
            for (var i = 0; i < 4; i++)
            {
                activity.AuditWriteFailed(8);
                activity.Availability("vpn-storage", "storage.access", false);
                clock.Advance(30);
            }
            activity.AuditWriteSucceeded();
            activity.AuditWriteSucceeded();
            activity.Flush(force: true);
        }
        var alert = Assert.Single(sent, x => x.Severity == 1);
        Assert.Equal(("audit.write.blocked", 271L), (alert.EventCode, alert.OccurredAt.ToUnixTimeSeconds()));
        Assert.Equal([211L, 331L], sent.Where(x => x.EventCode == "audit.write.recovered")
            .Select(x => x.OccurredAt.ToUnixTimeSeconds()));
        Assert.True(sent.Where(x => x.EventCode == "audit.write.failed").All(x => x.Severity == 3));
        Assert.Equal(11, sent.Where(x => x.EventCode == "audit.write.failed").Sum(x => int.Parse(x.Fields!["count"])));
    }
}
