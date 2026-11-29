using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net.Security;
using System.Security.Authentication;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Theory]
    [InlineData(false, 8)]
    [InlineData(true, 16)]
    public async Task PipelineKeepsTheSameUnconfirmedDataLimitWhilePreparingOnlyOneBatchAhead(bool pipeline, int prepared)
    {
        await using var test = new PipelineHarness(pipeline);
        var entered = NewPipelineSignal();
        var release = NewPipelineSignal();
        int writes = 0;
        test.OnTransport = async (_, token) =>
        {
            if (Interlocked.Increment(ref writes) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(token);
            }
        };
        test.OnEncoded = count =>
        {
            // 首批没有完成前，不能通过多取一批来扩大“流式”路径的实际缓冲容量。
            if (!release.Task.IsCompleted) Assert.InRange(count, 1, prepared);
        };
        test.QueueData(0, 128);
        test.Start();
        try
        {
            await entered.Task.WaitAsync(test.Token);
            await test.WaitUntilAsync(() => test.Session.EncryptedDataCount == prepared);
            Assert.Equal(0, test.Session.Sent);
            Assert.Equal(128, test.Session.UnconfirmedDataCount);
            // 现网的 128 是排队上限，额外八帧是同一写者的批内额度。两档都只能再补八帧。
            test.QueueData(128, 8);
            Assert.Equal(136, test.Session.UnconfirmedDataCount);
            Assert.Equal(OutboundQueueResult.Full, test.Session.QueueOutbound(CstpFrameType.Data, [0xff]));
            Assert.Equal(OutboundQueueResult.Accepted, test.Session.QueueOutbound(CstpFrameType.DpdResponse, [0xd1]));
            Assert.InRange(test.Session.PeakUnconfirmedDataCount, 128, 136);
            Assert.Equal(pipeline ? 1 : 0, test.Wire.DeferredBatchCount);

            release.TrySetResult();
            await test.WaitForRecordsAsync(137);
            await test.WaitUntilAsync(() => test.Session.Sent == 136 * sizeof(int));
            Assert.Equal(Enumerable.Range(0, 136), test.DataIds());
            Assert.Equal((byte)CstpFrameType.DpdResponse, test.Received.Last()[6]);
            await test.FinishAsync();
            test.AssertReleased();
        }
        finally { release.TrySetResult(); }
    }

    [Fact]
    public async Task PipelinePreservesControlFramePositionAndFlushesTheIdleTail()
    {
        await using var test = new PipelineHarness();
        var entered = NewPipelineSignal();
        var release = NewPipelineSignal();
        int writes = 0;
        test.OnTransport = async (_, token) =>
        {
            if (Interlocked.Increment(ref writes) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(token);
            }
        };
        test.QueueData(0, 10);
        Assert.Equal(OutboundQueueResult.Accepted, test.Session.QueueOutbound(CstpFrameType.DpdResponse, [7, 9]));
        test.QueueData(10, 20);
        test.Start();
        await entered.Task.WaitAsync(test.Token);
        release.TrySetResult();
        await test.WaitForRecordsAsync(31);
        Assert.Equal(Enumerable.Range(0, 30), test.DataIds());
        Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, [7, 9]), test.Received.ElementAt(10));
        await test.WaitUntilAsync(() => test.Session.EncryptedDataCount == 0);
        Assert.Equal(0, test.Wire.DeferredInFlight);
        Assert.Equal(30 * sizeof(int), test.Session.Sent);

        // 队列空闲时新收到的 DPD 不能等下一批业务数据才能发出。
        await test.InputWriter.WriteAsync(CstpCodec.Encode(CstpFrameType.DpdRequest, [0xa1]), test.Token);
        await test.WaitForRecordsAsync(32);
        Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, [0xa1]), test.Received.Last());
        await test.FinishAsync();
        test.AssertReleased();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PipelineEligibilityWithdrawalDrainsBeforeReturningToSerialWrites(bool changeBatchLimit)
    {
        await using var test = new PipelineHarness();
        var entered = NewPipelineSignal();
        var release = NewPipelineSignal();
        int writes = 0;
        test.OnTransport = async (_, token) =>
        {
            if (Interlocked.Increment(ref writes) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(token);
            }
        };
        test.OnEncoded = count =>
        {
            if (count != 12) return;
            if (changeBatchLimit) test.Session.TlsBatchFrameLimit = 16;
            else test.Wire.PipelineEnabled = false;
        };
        test.QueueData(0, 32);
        test.Start();
        await entered.Task.WaitAsync(test.Token);
        await test.WaitUntilAsync(() => Volatile.Read(ref test.Encoded) >= 12);
        release.TrySetResult();
        await test.WaitForRecordsAsync(32);
        await test.WaitUntilAsync(() => test.Session.EncryptedDataCount == 0);
        long previousDeferred = test.Wire.DeferredBatchCount;
        Assert.True(previousDeferred > 0);
        test.QueueData(32, 16);
        await test.WaitForRecordsAsync(48);
        await test.WaitUntilAsync(() => test.Session.Sent == 48 * sizeof(int));
        Assert.Equal(previousDeferred, test.Wire.DeferredBatchCount);
        Assert.Equal(Enumerable.Range(0, 48), test.DataIds());
        await test.FinishAsync();
        test.AssertReleased();
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(1, true)]
    [InlineData(2, true)]
    public async Task PipelineFailureCountsOnlyConfirmedBatchesAndDoesNotReplayPartialCiphertext(int failAt, bool cancel)
    {
        await using var test = new PipelineHarness();
        int writes = 0;
        byte[] partialPrefix = [];
        test.OnTransport = (bytes, token) =>
        {
            if (Interlocked.Increment(ref writes) != failAt) return ValueTask.CompletedTask;
            // 底层可能已经接收一个不完整前缀后失败；不能据此确认整批，更不能转串行重发。
            partialPrefix = bytes.Span[..3].ToArray();
            if (cancel)
            {
                test.Host.Cancel();
                token.ThrowIfCancellationRequested();
            }
            return ValueTask.FromException(new IOException("synthetic partial transport write"));
        };
        test.QueueData(0, 40);
        test.Start();
        if (cancel) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => test.Transfer.WaitAsync(test.Token));
        else await Assert.ThrowsAsync<IOException>(() => test.Transfer.WaitAsync(test.Token));
        Assert.Equal(new byte[] { 23, 3, 3 }, partialPrefix);
        Assert.Equal(failAt, writes);
        Assert.Equal((failAt - 1) * 8 * sizeof(int), test.Session.Sent);
        Assert.Equal(Enumerable.Range(0, (failAt - 1) * 8), test.DataIds());
        Assert.False(test.Wire.TryBeginBatch());
        await test.Registry.FinishAsync(test.Session);
        test.AssertReleased();
    }

    [Fact]
    public async Task PipelineAlertFlushThenFailureCountsOnlyTheConfirmedDataPrefix()
    {
        await using var test = new PipelineHarness();
        int writes = 0;
        test.OnTransport = (_, _) => Interlocked.Increment(ref writes) == 4
            ? ValueTask.FromException(new IOException("synthetic failure after TLS alert")) : ValueTask.CompletedTask;
        test.BeforeEncode = async (index, token) =>
        {
            // 第三次底层写是读侧告警；它必须排在首批和第二批的两个已产生记录之后。
            if (index == 11) await test.Wire.WriteAsync(new byte[] { 21, 3, 3, 0, 2, 1, 0 }, token);
        };
        test.QueueData(0, 32);
        test.Start();
        await Assert.ThrowsAsync<IOException>(() => test.Transfer.WaitAsync(test.Token));
        Assert.Equal(4, writes);
        Assert.Equal(Enumerable.Range(0, 10), test.DataIds());
        Assert.Equal(10 * sizeof(int), test.Session.Sent);
        Assert.Equal(new byte[] { 23, 23, 23, 23, 23, 23, 23, 23, 23, 23, 21 }, test.RecordTypes.ToArray());
        await test.Registry.FinishAsync(test.Session);
        test.AssertReleased();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tls12PipelineDeliversDecryptableOrderedFramesAndAnIdleDpd(bool pipeline)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var host = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var token = deadline.Token;
        var forward = new Pipe();
        var reverse = new Pipe();
        using var serverTransport = new TlsBootstrapTests.Duplex(reverse.Writer.AsStream(), forward.Reader.AsStream());
        using var clientTransport = new TlsBootstrapTests.Duplex(forward.Writer.AsStream(), reverse.Reader.AsStream());
        var budget = new SendBufferBudget(128 * 1024);
        using var wire = new TlsRecordBatchStream(serverTransport, budget) { PipelineEnabled = pipeline };
        using var certificate = VpnStore.CreateSelfSigned("unit.test");
        var context = SslStreamCertificateContext.Create(certificate, null, offline: true);
        using var server = new SslStream(wire, leaveInnerStreamOpen: true);
        using var client = new SslStream(clientTransport, leaveInnerStreamOpen: true, (_, peer, _, errors) =>
            peer?.GetCertHashString() == certificate.GetCertHashString() &&
            (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None);
        await Task.WhenAll(
            server.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            { ServerCertificateContext = context, EnabledSslProtocols = SslProtocols.Tls12 }, token),
            client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            { TargetHost = "unit.test", EnabledSslProtocols = SslProtocols.Tls12 }, token));
        using var tun = new MemoryDevice();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "synthetic-tls12", out _));
        var expected = new List<byte[]>();
        for (int i = 0; i < 49; i++)
        {
            byte[] payload = [(byte)i, 0xa5, 0x5a];
            var type = i == 17 ? CstpFrameType.DpdResponse : CstpFrameType.Data;
            expected.Add(CstpCodec.Encode(type, payload));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(type, payload));
        }
        var transfer = CstpTransfer.RunAsync(server, server, tun, session, registry, host.Token, tlsBatches: wire);
        try
        {
            foreach (var frame in expected)
            {
                byte[] actual = new byte[frame.Length];
                await client.ReadExactlyAsync(actual, token);
                Assert.Equal(frame, actual);
            }
            byte[] probe = [0xc3, 0xd4];
            await client.WriteAsync(CstpCodec.Encode(CstpFrameType.DpdRequest, probe), token);
            byte[] reply = new byte[CstpCodec.HeaderSize + probe.Length];
            await client.ReadExactlyAsync(reply, token);
            Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, probe), reply);
            Assert.Equal(pipeline, wire.DeferredBatchCount > 0);
            await client.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await transfer.WaitAsync(token);
            Assert.Equal(48 * 3, session.Sent);
            Assert.Equal(0, session.UnconfirmedDataCount);
            Assert.Equal(0, budget.UsedBytes);
        }
        finally
        {
            await host.CancelAsync();
            try { await transfer; } catch (OperationCanceledException) { }
            await registry.FinishAsync(session);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PipelineCancellationOrDisconnectReturnsBothCiphertextSlots(bool disconnect)
    {
        await using var test = new PipelineHarness();
        var entered = NewPipelineSignal();
        test.OnTransport = async (_, token) =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
        };
        test.QueueData(0, 40);
        test.Start();
        await entered.Task.WaitAsync(test.Token);
        await test.WaitUntilAsync(() => test.Session.EncryptedDataCount == 16);
        if (disconnect)
        {
            await test.InputWriter.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), test.Token);
            await test.Transfer.WaitAsync(test.Token);
        }
        else
        {
            await test.Host.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => test.Transfer.WaitAsync(test.Token));
        }
        Assert.Equal(0, test.Session.Sent);
        Assert.Empty(test.Received);
        await test.Registry.FinishAsync(test.Session);
        test.AssertReleased();
    }

    [Fact]
    public async Task ASlowPipelineDoesNotBlockAnotherSessionsDataAndDpd()
    {
        // 两条连接共用进程预算；慢连接只能占自己的两块密文槽，不能占住另一连接的发送门闩。
        var budget = new SendBufferBudget(1024 * 1024);
        await using var slow = new PipelineHarness(budget: budget);
        await using var fast = new PipelineHarness(budget: budget);
        var entered = NewPipelineSignal();
        slow.OnTransport = async (_, token) =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
        };
        slow.QueueData(0, 40);
        slow.Start();
        await entered.Task.WaitAsync(slow.Token);
        await slow.WaitUntilAsync(() => slow.Session.EncryptedDataCount == 16);
        fast.QueueData(0, 25);
        fast.Start();
        await fast.InputWriter.WriteAsync(CstpCodec.Encode(CstpFrameType.DpdRequest, [0x72]), fast.Token);
        await fast.WaitForRecordsAsync(26);
        Assert.Equal(Enumerable.Range(0, 25), fast.DataIds());
        Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, [0x72]), fast.Received.Last());
        Assert.False(slow.Transfer.IsCompleted);
        await fast.FinishAsync();
        await slow.Host.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slow.Transfer.WaitAsync(slow.Token));
        await slow.Registry.FinishAsync(slow.Session);
        Assert.Equal(0, budget.UsedBytes);
        slow.AssertReleased();
        fast.AssertReleased();
    }

    private static TaskCompletionSource NewPipelineSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    // 合成记录用于把阻塞和故障精准放在传输边界。真实 TLS 套接字由独立隔离回放覆盖。
    private sealed class PipelineHarness : IAsyncDisposable
    {
        private readonly CancellationTokenSource deadline = new(TimeSpan.FromSeconds(10));
        internal readonly CancellationTokenSource Host;
        internal readonly SendBufferBudget Budget;
        private readonly TrackingFramePool frames = new(), ciphertext = new();
        internal readonly TunnelRegistry Registry;
        internal readonly TunnelConnection Session;
        internal readonly TlsRecordBatchStream Wire;
        private readonly MemoryDevice tun = new();
        private readonly Stream reader;
        internal readonly Stream InputWriter;
        private readonly FrameWriteStream transport, encoder;
        internal readonly ConcurrentQueue<byte[]> Received = new();
        internal readonly ConcurrentQueue<byte> RecordTypes = new();
        internal Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? OnTransport;
        internal Func<int, CancellationToken, ValueTask>? BeforeEncode;
        internal Action<int>? OnEncoded;
        internal int Encoded;
        internal Task Transfer { get; private set; } = Task.CompletedTask;
        internal CancellationToken Token => deadline.Token;

        internal PipelineHarness(bool pipeline = true, SendBufferBudget? budget = null)
        {
            Host = CancellationTokenSource.CreateLinkedTokenSource(Token);
            Budget = budget ?? new SendBufferBudget(512 * 1024);
            Registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { },
                framePool: frames, sendQueueFrames: 128, sendBufferBudget: Budget);
            Session = Assert.IsType<TunnelConnection>(Registry.Start(User, "synthetic-pipeline", out _));
            transport = new FrameWriteStream(async (bytes, token) =>
            {
                if (OnTransport != null) await OnTransport(bytes, token);
                int offset = 0;
                while (offset < bytes.Length)
                {
                    byte type = bytes.Span[offset];
                    Assert.Contains(type, new byte[] { 21, 23 });
                    RecordTypes.Enqueue(type);
                    int length = BinaryPrimitives.ReadUInt16BigEndian(bytes.Span[(offset + 3)..]);
                    if (type == 23) Received.Enqueue(bytes.Slice(offset + 5, length).ToArray());
                    offset += length + 5;
                }
                Assert.Equal(bytes.Length, offset);
            });
            Wire = new TlsRecordBatchStream(transport, Budget, ciphertext) { PipelineEnabled = pipeline };
            encoder = new FrameWriteStream(async (bytes, token) =>
            {
                if (BeforeEncode != null) await BeforeEncode(Volatile.Read(ref Encoded) + 1, token);
                byte[] record = new byte[bytes.Length + 5];
                record[0] = 23; record[1] = 3; record[2] = 3;
                BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3), checked((ushort)bytes.Length));
                bytes.CopyTo(record.AsMemory(5));
                await Wire.WriteAsync(record, token);
                int count = Interlocked.Increment(ref Encoded);
                OnEncoded?.Invoke(count);
            });
            var input = new Pipe();
            reader = input.Reader.AsStream();
            InputWriter = input.Writer.AsStream();
        }

        internal void QueueData(int first, int count)
        {
            Span<byte> payload = stackalloc byte[sizeof(int)];
            for (int i = first; i < first + count; i++)
            {
                BinaryPrimitives.WriteInt32BigEndian(payload, i);
                Assert.Equal(OutboundQueueResult.Accepted, Session.QueueOutbound(CstpFrameType.Data, payload));
            }
        }

        internal IEnumerable<int> DataIds() => Received.Where(frame => frame[6] == (byte)CstpFrameType.Data)
            .Select(frame => BinaryPrimitives.ReadInt32BigEndian(frame.AsSpan(CstpCodec.HeaderSize)));

        internal void Start() => Transfer = CstpTransfer.RunAsync(reader, encoder, tun, Session, Registry, Host.Token, tlsBatches: Wire);
        internal Task WaitForRecordsAsync(int count) => WaitUntilAsync(() => Received.Count == count);

        internal async Task WaitUntilAsync(Func<bool> predicate)
        {
            while (!predicate())
            {
                if (Transfer.IsFaulted) await Transfer;
                await Task.Delay(1, Token);
            }
        }

        internal async Task FinishAsync()
        {
            Session.CloseOutbound();
            await Transfer.WaitAsync(Token);
            await Registry.FinishAsync(Session);
        }

        internal void AssertReleased()
        {
            Assert.Equal(0, Session.UnconfirmedDataCount);
            Assert.Equal(0, Session.EncryptedDataCount);
            Assert.Equal(0, Wire.DeferredInFlight);
            Assert.Equal(0, frames.Outstanding);
            Assert.Equal(0, ciphertext.Outstanding);
            Assert.Equal(0, frames.InvalidReturns);
            Assert.Equal(0, ciphertext.InvalidReturns);
            Assert.Equal(0, Budget.UsedBytes);
        }

        public async ValueTask DisposeAsync()
        {
            await Host.CancelAsync();
            try { await Transfer.WaitAsync(Token); }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            await Registry.FinishAsync(Session);
            Wire.Dispose();
            encoder.Dispose();
            transport.Dispose();
            reader.Dispose();
            InputWriter.Dispose();
            tun.Dispose();
            Host.Dispose();
            deadline.Dispose();
        }
    }
}
