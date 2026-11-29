using Tongyan.Vpn.Daemon.Workers;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class DtlsSendTimingsTests
{
    [Fact]
    public void SamplesOneDataAttemptPerBlockAndSumsRetriesWithinItsLockHold()
    {
        var timings = new DtlsSendTimings();
        var gate = new Lock();
        for (int i = 0; i < 512; i++)
        {
            var sample = timings.BeginData(i + 1);
            sample.RequestGate();
            using (gate.EnterScope())
            {
                sample.EnteredGate();
                sample.Encrypted(sample.Now());
                sample.WantWrite();
                sample.Drained(sample.Now());
                sample.Encrypted(sample.Now());
                sample.Drained(sample.Now());
                sample.Sent(sample.Now());
                sample.Polled(sample.Now());
                sample.Sent(sample.Now());
                sample.LeavingGate();
            }
            sample.Complete();
        }
        var state = timings.Snapshot();
        Assert.Equal(2, state.SampledDataCalls);
        Assert.Equal(1 + 258, state.SampledPlaintextBytes);
        Assert.Equal(2, state.SampledWantWrite);
        Assert.Equal(4, state.SampledSendCalls);
        Assert.Equal(2, state.SampledPollCalls);
        Assert.InRange(state.EncryptTotalUs + state.DrainTotalUs + state.SocketSendTotalUs + state.SocketPollTotalUs,
            0, state.GateHeldTotalUs + 0.001);
        Assert.True(state.GateWaitTotalUs >= 0);
        Assert.True(state.GateHeldTotalUs > 0);
    }
}
