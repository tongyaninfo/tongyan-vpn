using System.Buffers.Binary;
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
    public async Task TlsUplinkAdvertisesMssForNegotiatedMtu()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User with { Group = Group with { Mtu = 1399 } }, "source", out _));
        using var tun = new MemoryDevice();
        // 合成的 IPv4 SYN 从本次租约 10.50.0.2 发往 10.9.0.8，原始 MSS 为 1460。
        var syn = Convert.FromHexString("4500002C00014000400626870A3200020A0900089C4101BB00000001000000006002FFFFE5E40000020405B4");
        byte[] wire = [.. CstpCodec.Encode(CstpFrameType.Data, syn), .. CstpCodec.Encode(CstpFrameType.Disconnect, [])];
        using var reader = new MemoryStream(wire);
        try
        {
            await CstpTransfer.RunAsync(reader, Stream.Null, tun, session, registry, deadline.Token);
            Assert.True(tun.Written.Reader.TryRead(out var forwarded));
            Assert.Equal(1359, BinaryPrimitives.ReadUInt16BigEndian(forwarded.AsSpan(42)));
            Assert.Equal(0xe649, BinaryPrimitives.ReadUInt16BigEndian(forwarded.AsSpan(36)));
        }
        finally { await registry.FinishAsync(session); }
    }

    [Fact]
    public async Task FragmentedUplinkBorrowsOneBufferAcrossTunPeerAndDpd()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        int id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { });
        var sender = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        var peer = Assert.IsType<TunnelConnection>(registry.Start(User with { UserId = "22" }, "source", out _));
        var pool = new TrackingFramePool();
        using var tun = new MemoryDevice();
        using var wire = new MemoryStream();
        using var output = new MemoryStream();
        try
        {
            var small = Packet(sender.Info.Address, "10.9.0.8");
            byte[] large = new byte[Group.Mtu];
            small.CopyTo(large, 0);
            BinaryPrimitives.WriteUInt16BigEndian(large.AsSpan(2), (ushort)large.Length);
            large.AsSpan(20).Fill(0x37);
            var direct = Packet(sender.Info.Address, peer.Info.Address);
            byte[] probe = [0x68, 0x27, 0x9c];
            // 后续读包会重用同一块租约，排队的 DPD 和互访包必须各自保留原始有效内容。
            Frame(CstpFrameType.Data, large);
            Frame(CstpFrameType.DpdRequest, probe);
            Frame(CstpFrameType.Data, direct);
            Frame(CstpFrameType.Data, small);
            Frame(CstpFrameType.Data, small[..19]);
            Frame(CstpFrameType.KeepAlive, []);
            Frame(CstpFrameType.Data, large);
            Frame(CstpFrameType.Disconnect, []);
            using var reader = new FragmentedInput(wire.ToArray());
            await CstpTransfer.RunAsync(reader, output, tun, sender, registry, deadline.Token, receivePool: pool);

            Assert.True(tun.Written.Reader.TryRead(out var first));
            Assert.Equal(large, first);
            Assert.True(tun.Written.Reader.TryRead(out var second));
            Assert.Equal(small, second);
            Assert.True(tun.Written.Reader.TryRead(out var third));
            Assert.Equal(large, third);
            Assert.False(tun.Written.Reader.TryRead(out _));
            Assert.True(peer.TryReadOutbound(out var queued));
            try { Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, direct), queued.Bytes.ToArray()); }
            finally { peer.ReturnOutbound(queued); }
            Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, probe), output.ToArray());
            Assert.Equal(2 * large.Length + small.Length + direct.Length, sender.Received);
            Assert.Equal(1, sender.Dropped);
            Assert.Equal(1, pool.Rents);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0, pool.InvalidReturns);
        }
        finally
        {
            await registry.FinishAsync(sender);
            await registry.FinishAsync(peer);
        }

        void Frame(CstpFrameType type, byte[] payload) => wire.Write(CstpCodec.Encode(type, payload));
    }

    [Theory]
    [InlineData("partial-header")]
    [InlineData("partial-body")]
    [InlineData("bad-control-length")]
    [InlineData("oversize")]
    [InlineData("cancel-partial")]
    public async Task InvalidOrInterruptedReceiveClearsLeaseWithoutForwarding(string ending)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var host = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        var pool = new TrackingFramePool();
        using var tun = new MemoryDevice();
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        byte[] frame = CstpCodec.Encode(CstpFrameType.Data, Packet(session.Info.Address, "10.9.0.8"));
        if (ending == "bad-control-length") frame[6] = (byte)CstpFrameType.KeepAlive;
        if (ending == "oversize") BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(4), (ushort)(Group.Mtu + 1));
        int sent = ending == "partial-header" ? 5 : frame.Length - 5;
        await input.Writer.WriteAsync(frame.AsMemory(0, sent), deadline.Token);
        if (ending != "cancel-partial") await input.Writer.CompleteAsync();
        try
        {
            var transfer = CstpTransfer.RunAsync(reader, Stream.Null, tun, session, registry, host.Token, receivePool: pool);
            if (ending == "cancel-partial")
            {
                Assert.False(transfer.IsCompleted);
                Assert.Equal(1, pool.Outstanding);
                await host.CancelAsync();
                try { await transfer.WaitAsync(deadline.Token); } catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { }
            }
            else if (ending is "bad-control-length" or "oversize")
                await Assert.ThrowsAsync<InvalidDataException>(() => transfer.WaitAsync(deadline.Token));
            else
                await Assert.ThrowsAsync<EndOfStreamException>(() => transfer.WaitAsync(deadline.Token));
            Assert.False(tun.Written.Reader.TryRead(out _));
            Assert.Equal(0, session.Received);
            Assert.Equal(1, pool.Rents);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0, pool.InvalidReturns);
        }
        finally
        {
            if (ending == "cancel-partial") await input.Writer.CompleteAsync();
            await registry.FinishAsync(session);
        }
    }

    private sealed class FragmentedInput(byte[] wire) : MemoryStream(wire)
    {
        // 每次最多返回三字节，帧头、短包和最大合法负载都会跨读取边界。
        public override ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken token = default)
            => base.ReadAsync(destination[..Math.Min(destination.Length, 3)], token);
    }
}
