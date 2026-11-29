using System.Net.Sockets;
using System.Text;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class TlsWriterTrialTests
{
    [Fact]
    public async Task RetainedTrialControlsDoNotEnableAbandonedPipeline()
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { });
        var first = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.1", out _));
        var second = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.2", out _));
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var wire = new TlsRecordBatchStream(Stream.Null);
        var trial = new TlsWriterTrial();
        try
        {
            trial.Connected(first, socket, wire);
            Assert.False(wire.PipelineEnabled);
            trial.Refresh(0, 8);
            Assert.False(wire.PipelineEnabled);
            trial.Connected(second, null);
            Assert.False(wire.PipelineEnabled);
            trial.Disconnected(second);
            Assert.False(wire.PipelineEnabled);
            trial.Refresh(0, 16);
            Assert.False(wire.PipelineEnabled);
            trial.Refresh(0, reuse: true);
            Assert.False(wire.PipelineEnabled);
            trial.Refresh(1);
            Assert.False(wire.PipelineEnabled);
            trial.Refresh(0, 8);
            Assert.False(wire.PipelineEnabled);
            trial.Refresh(0);
            Assert.False(wire.PipelineEnabled);
            trial.Refresh(0);
            trial.Disconnected(first);
            Assert.False(wire.PipelineEnabled);
        }
        finally
        {
            trial.Disconnected(first);
            trial.Disconnected(second);
            await registry.FinishAsync(second);
            await registry.FinishAsync(first);
        }
    }

    [Theory]
    [InlineData("8", 8)]
    [InlineData("16\r\n", 16)]
    [InlineData("16\n", 16)]
    [InlineData("16\r\nx", null)]
    [InlineData("16 ", null)]
    [InlineData("", null)]
    public void BatchSizeRequiresExactControlledSetting(string input, int? expected)
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(input));
        Assert.Equal(expected, TlsWriterTrial.ReadBatchFrames(stream));
    }

    [Fact]
    public async Task LargerBatchRequiresOneEligibleTlsWriterAndRevertsOnDetach()
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { });
        var first = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.1", out _));
        var second = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.2", out _));
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var wire = new TlsRecordBatchStream(Stream.Null);
        var trial = new TlsWriterTrial();
        try
        {
            trial.Refresh(0, 16, reuse: true);
            trial.Connected(first, socket, wire);
            Assert.Equal(16, first.TlsBatchFrameLimit);
            Assert.True(wire.ReuseBatchLease);
            trial.Connected(second, null);
            Assert.Equal(8, first.TlsBatchFrameLimit);
            Assert.Equal(8, second.TlsBatchFrameLimit);
            Assert.False(wire.ReuseBatchLease);
            trial.Disconnected(second);
            Assert.Equal(16, first.TlsBatchFrameLimit);
            Assert.True(wire.ReuseBatchLease);
            trial.Refresh(1, 16, reuse: true);
            Assert.Equal(8, first.TlsBatchFrameLimit);
            Assert.True(wire.ReuseBatchLease);
            trial.Refresh(0, 8);
            Assert.Equal(8, first.TlsBatchFrameLimit);
            Assert.False(wire.ReuseBatchLease);
            trial.Refresh(0, 16);
            trial.Refresh(0);
            Assert.Equal(8, first.TlsBatchFrameLimit);
            trial.Refresh(0, 16, reuse: true);
            trial.Disconnected(first);
            Assert.Equal(8, first.TlsBatchFrameLimit);
            Assert.False(wire.ReuseBatchLease);
            trial.Connected(second, null);
            Assert.Equal(8, second.TlsBatchFrameLimit);
        }
        finally
        {
            trial.Disconnected(first);
            trial.Disconnected(second);
            await registry.FinishAsync(second);
            await registry.FinishAsync(first);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RestoreActualSocketSettingAndStopObservingAcrossSessionChanges(bool original)
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { });
        var first = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.1", out _));
        var second = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.2", out _));
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = original };
        var trial = new TlsWriterTrial();
        try
        {
            trial.Connected(first, socket);
            Assert.Null(first.WriterProbe);
            trial.Refresh(1);
            var probe = Assert.IsType<TlsWriterProbe>(first.WriterProbe);
            Assert.Equal(original, socket.NoDelay);
            trial.Refresh(2);
            Assert.Same(probe, first.WriterProbe);
            Assert.True(socket.NoDelay);
            trial.Refresh(1);
            Assert.Equal(original, socket.NoDelay);

            // 第二条会话即使没有可观测的 TLS 套接字，也必须让唯一会话的实验失效。
            trial.Refresh(2);
            trial.Connected(second, null);
            Assert.Null(first.WriterProbe);
            Assert.Null(second.WriterProbe);
            Assert.Equal(original, socket.NoDelay);
            trial.Disconnected(second);
            Assert.True(socket.NoDelay);
            Assert.NotNull(first.WriterProbe);
            trial.Refresh(-1);
            Assert.Null(first.WriterProbe);
            Assert.Equal(original, socket.NoDelay);
            trial.Refresh(2);
            trial.Disconnected(first);
            Assert.Null(first.WriterProbe);
            Assert.Equal(original, socket.NoDelay);
        }
        finally
        {
            trial.Disconnected(first);
            trial.Disconnected(second);
            await registry.FinishAsync(second);
            await registry.FinishAsync(first);
        }
    }
}
