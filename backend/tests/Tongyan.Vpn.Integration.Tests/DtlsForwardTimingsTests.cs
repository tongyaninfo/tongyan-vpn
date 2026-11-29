using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task DtlsSamplesOnlyExecutedForwardingStagesAndChargesOnlyDeliveredBytes()
    {
        var clock = new FakeClock();
        var audit = new SessionResourceAudit(clock, _ => { }, _ => { });
        var traffic = new TrafficMeter(clock, _ => { }, _ => { });
        var registry = new TunnelRegistry(() => 31, (_, _, _) => { }, (_, _, _) => { }, () => { }, audit, traffic: traffic);
        var connection = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        byte[] packet = Packet(connection.Info.Address, "10.9.0.53");
        var timing = new DtlsReceiveTimings();
        using var device = new MemoryDevice();
        try
        {
            // 前 255 份不采样，随后在同一个密文样本中分别触发成功、TUN 忙、前置 ACL 拒绝。
            for (int i = 1; i < 256; i++)
                Assert.Null(timing.BeginProcessing().ForwardBreakdown);
            var sample = timing.BeginProcessing();
            Assert.NotNull(sample.ForwardBreakdown);
            registry.RouteFromClient(connection, packet, device, sample.ForwardBreakdown);
            Assert.True(device.Written.Writer.TryComplete());
            registry.RouteFromClient(connection, packet, device, sample.ForwardBreakdown);
            registry.RouteFromClient(connection, packet.AsSpan(0, 10), device, sample.ForwardBreakdown);
            sample.Complete();

            var result = timing.Snapshot(0, 0, 0, false, 0, 0, 0);
            Assert.Equal(1, result.SampledDatagrams);
            var detail = Assert.IsType<DtlsForwardDiagnostics>(result.ForwardBreakdown);
            Assert.Equal(2, detail.RegistryLockSamples);
            Assert.Equal(2, detail.TunWriteSamples);
            Assert.Equal(1, detail.AuditSamples);
            Assert.Equal(1, detail.AccountingSamples);
            Assert.Equal(packet.Length, connection.Received);
            Assert.Equal(packet, await device.Written.Reader.ReadAsync());
        }
        finally { await registry.FinishAsync(connection); }
    }
}
