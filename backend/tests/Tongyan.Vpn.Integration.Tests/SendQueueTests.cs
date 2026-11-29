using System.IO.Pipelines;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task TlsBatchHintUsesTheQueueAtDequeueAndHandoff()
    {
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        try
        {
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [1]));
            Assert.True(session.TryReadOutbound(out var first));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [2]));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.KeepAlive, []));
            Assert.False(first.HadQueuedSuccessor);
            Assert.True(session.ReturnOutboundAndTryReadNext(first, -1, default, out var second));
            Assert.True(second.HadQueuedSuccessor);
            Assert.True(session.ReturnOutboundAndTryReadNext(second, -1, default, out var control));
            Assert.Equal(CstpFrameType.KeepAlive, control.Type);
            Assert.False(control.HadQueuedSuccessor);
            session.ReturnOutbound(control);
        }
        finally { await registry.FinishAsync(session); }
    }

    [Theory]
    [InlineData(32)]
    [InlineData(128)]
    public async Task DataCapacityLeavesTwoControlSlotsInTheSameFifo(int capacity)
    {
        var pool = new TrackingFramePool();
        var registry = capacity == 32
            ? new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, framePool: pool)
            : new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, framePool: pool,
                sendQueueFrames: capacity);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        try
        {
            for (int id = 0; id < capacity; id++)
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [(byte)id]));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [0xf0]));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.DpdRequest, [0xd1]));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.DpdResponse, [0xd2]));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.DpdResponse, [0xd3]));
            Assert.Equal(capacity + 2, pool.Rents);
            Assert.Equal(capacity + 2, session.OutboundCount);

            // 取走首个 DATA 后可再次补一个 DATA；已接收的两个控制帧仍应排在它前面。
            ReadOne(CstpFrameType.Data, 0);
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [0xee]));
            for (int id = 1; id < capacity; id++) ReadOne(CstpFrameType.Data, (byte)id);
            ReadOne(CstpFrameType.DpdRequest, 0xd1);
            ReadOne(CstpFrameType.DpdResponse, 0xd2);
            ReadOne(CstpFrameType.Data, 0xee);
            Assert.False(session.TryReadOutbound(out _));

            // 空闲的数据槽可承载控制帧，控制突发同样受总额度约束。
            for (int id = 0; id < capacity + 2; id++)
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.DpdRequest, [(byte)id]));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [0xff]));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.DpdRequest, [0xff]));
            for (int id = 0; id < capacity + 2; id++) ReadOne(CstpFrameType.DpdRequest, (byte)id);
        }
        finally { await registry.FinishAsync(session); }
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);

        void ReadOne(CstpFrameType type, byte marker)
        {
            Assert.True(session.TryReadOutbound(out var frame));
            try { Assert.Equal(CstpCodec.Encode(type, [marker]), frame.Bytes.ToArray()); }
            finally { session.ReturnOutbound(frame); }
        }
    }

    [Fact]
    public async Task ConcurrentSessionsShareActualRentedBytesAndReleaseIdleBuffers()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var pool = new TrackingFramePool();
        int bytesPerSlot = CstpCodec.HeaderSize + Group.Mtu + TrackingFramePool.ExtraBytes;
        const int slots = 7;
        var budget = new SendBufferBudget((long)bytesPerSlot * slots);
        long next = 0;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref next), (_, _, _) => { }, (_, _) => { },
            () => { }, framePool: pool, sendBufferBudget: budget);
        var first = Assert.IsType<TunnelConnection>(registry.Start(User, "first", out _));
        var second = Assert.IsType<TunnelConnection>(registry.Start(User, "second", out _));
        try
        {
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var pending = Enumerable.Range(0, 24).Select(async index =>
            {
                await start.Task;
                var target = index % 2 == 0 ? first : second;
                return target.QueueOutbound(CstpFrameType.Data, [(byte)index]);
            }).ToArray();
            start.SetResult();
            var admissions = await Task.WhenAll(pending).WaitAsync(deadline.Token);
            Assert.Equal(slots, admissions.Count(value => value == OutboundQueueResult.Accepted));
            Assert.Equal(admissions.Length - slots, admissions.Count(value => value == OutboundQueueResult.BudgetExceeded));
            Assert.Equal(slots, pool.Outstanding);
            Assert.Equal((long)slots * bytesPerSlot, budget.UsedBytes);
            Assert.Equal(budget.UsedBytes, first.Snapshot().SendDiagnostics!.ProcessBufferBytes);
            Assert.Equal(budget.LimitBytes, second.Snapshot().SendDiagnostics!.ProcessBufferLimitBytes);
            registry.RouteToClient(Packet("10.9.0.11", second.Info.Address));
            Assert.Equal(1, second.Dropped);
            Assert.Equal(0, second.Snapshot().SendDiagnostics!.QueueFullCount);

            var seen = new HashSet<byte>();
            foreach (var session in new[] { first, second })
            {
                while (session.TryReadOutbound(out var frame))
                {
                    try { Assert.True(seen.Add(frame.Bytes.Span[CstpCodec.HeaderSize])); }
                    finally { session.ReturnOutbound(frame); }
                }
                // 连续空闲维护无需等待实时时钟，应把该会话的所有缓存及预算交还。
                session.TrimIdleSendBuffers();
                session.TrimIdleSendBuffers();
            }
            Assert.Equal(Enumerable.Range(0, admissions.Length)
                .Where(index => admissions[index] == OutboundQueueResult.Accepted).Select(index => (byte)index), seen.Order());
            Assert.Equal(0, budget.UsedBytes);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0L, second.Snapshot().SendDiagnostics!.ProcessBufferBytes);
            Assert.Equal(OutboundQueueResult.Accepted, second.QueueOutbound(CstpFrameType.Data, [0xf1]));
            Assert.Equal(bytesPerSlot, budget.UsedBytes);
            Assert.Equal((long)bytesPerSlot, first.Snapshot().SendDiagnostics!.ProcessBufferBytes);
        }
        finally
        {
            await registry.FinishAsync(first);
            await registry.FinishAsync(second);
        }
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    [Fact]
    public async Task SlowWriterWithDpdBurstClosesOnlyItsSessionAndReleasesItsBudget()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var pool = new TrackingFramePool();
        int bytesPerSlot = CstpCodec.HeaderSize + Group.Mtu + TrackingFramePool.ExtraBytes;
        var budget = new SendBufferBudget((long)bytesPerSlot * 40);
        long next = 0;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref next), (_, _, _) => { }, (_, _) => { },
            () => { }, framePool: pool, sendQueueFrames: 32, sendBufferBudget: budget);
        var slow = Assert.IsType<TunnelConnection>(registry.Start(User, "slow", out _));
        var other = Assert.IsType<TunnelConnection>(registry.Start(User, "other", out _));
        var writeStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var writer = new FrameWriteStream(async (_, token) =>
        {
            writeStarted.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
        });
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var sender = input.Writer.AsStream();
        using var device = new MemoryDevice();
        var slowPacket = Packet("10.9.0.11", slow.Info.Address);
        var otherPacket = Packet("10.9.0.11", other.Info.Address);
        registry.RouteToClient(slowPacket);
        var run = CstpTransfer.RunAsync(reader, writer, device, slow, registry, deadline.Token);
        try
        {
            await writeStarted.Task.WaitAsync(deadline.Token);
            for (int i = 0; i < 33; i++) registry.RouteToClient(slowPacket);
            Assert.Equal(32, slow.OutboundCount);
            Assert.Equal(1, slow.Dropped);
            registry.RouteToClient(otherPacket);
            Assert.True(other.TryReadOutbound(out var ownFrame));
            try { Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, otherPacket), ownFrame.Bytes.ToArray()); }
            finally { other.ReturnOutbound(ownFrame); }

            // 每个 DPD 请求经接收循环生成实际应答；第三个超出两个预留槽，应使慢会话收尾。
            for (byte marker = 1; marker <= 3; marker++)
                await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.DpdRequest, [marker]), deadline.Token);
            await run.WaitAsync(deadline.Token);
            Assert.Equal("backpressure", slow.Reason);
            Assert.Equal(0, slow.Sent);
            Assert.Equal(0, slow.OutboundCount);
            Assert.Equal(36, pool.Rents);
            Assert.Equal(1, pool.Outstanding);
            Assert.Equal(bytesPerSlot, budget.UsedBytes);
            registry.RouteToClient(otherPacket);
            Assert.True(other.TryReadOutbound(out var afterClose));
            other.ReturnOutbound(afterClose);
            Assert.Equal(0, other.Dropped);
        }
        finally
        {
            await deadline.CancelAsync();
            try { await run; } catch (OperationCanceledException) { }
            await registry.FinishAsync(slow);
            await registry.FinishAsync(other);
        }
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }
}
