using Tongyan.Vpn.Daemon.Workers;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class DtlsReceiveTimingsTests
{
    [Fact]
    public void CountsFinishedWorkAndTheNextReceiveSubmissionIndependently()
    {
        var timing = new DtlsReceiveTimings();
        var gate = new Lock();
        for (int i = 0; i < 256; i++)
        {
            timing.BeforeReceive();
            timing.AfterReceive();
            var sample = timing.BeginProcessing();
            using (sample.Enter(gate)) { sample.EndNative(sample.Timestamp()); }
            sample.EndForwarding(sample.Timestamp());
            sample.Complete();
        }
        // 最后一次读取已经完成，只有再次提交读取才形成“完成到重投”的有效样本。
        var before = timing.Snapshot(0, 0, 0, false, 0, 0, 0);
        Assert.Equal(1, before.SampledDatagrams);
        Assert.Equal(0, before.RepostSamples);
        timing.BeforeReceive();
        timing.BeforeReceive();
        var after = timing.Snapshot(0, 0, 0, false, 0, 0, 0);
        Assert.Equal(1, after.RepostSamples);
        Assert.Equal(1, after.SampledDatagrams);
    }
}
