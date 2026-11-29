using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Net.Security;
using System.Security.Authentication;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task DeferredTlsAllowsOneProducingBatchButDoesNotConfirmItsBytesEarly()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var entered = NewSignal();
        var release = NewSignal();
        var pool = new TrackingFramePool();
        var budget = new SendBufferBudget(2 * (16384 + TrackingFramePool.ExtraBytes));
        using var output = new MemoryStream();
        int writes = 0;
        using var transport = new FrameWriteStream(async (bytes, token) =>
        {
            if (Interlocked.Increment(ref writes) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(token);
                Assert.Equal(DeferredRecord(1), bytes.ToArray());
            }
            await output.WriteAsync(bytes, token);
        });
        using var wire = new TlsRecordBatchStream(transport, budget, pool);
        try
        {
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(1), deadline.Token);
            Task first = await wire.EndBatchDeferredAsync(deadline.Token);
            await entered.Task.WaitAsync(deadline.Token);
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(2), deadline.Token);
            Assert.Equal(0, wire.Committed);
            Assert.Equal(12, wire.Produced);
            Assert.Equal(2, pool.Outstanding);
            var secondHandoff = wire.EndBatchDeferredAsync(deadline.Token).AsTask();
            Assert.False(secondHandoff.IsCompleted);
            Assert.False(wire.TryBeginBatch());
            Assert.Equal(1, wire.DeferredInFlight);
            release.TrySetResult();
            await first.WaitAsync(deadline.Token);
            Task second = await secondHandoff.WaitAsync(deadline.Token);
            await second.WaitAsync(deadline.Token);
            await wire.DrainDeferredAsync(deadline.Token);
            Assert.Equal(DeferredRecord(1).Concat(DeferredRecord(2)), output.ToArray());
            Assert.Equal(12, wire.Committed);
            Assert.Equal(2, wire.TransportWrites);
            Assert.Equal(2, wire.DeferredBatchCount);
            Assert.Equal(1, wire.DeferredPeakInFlight);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0, pool.InvalidReturns);
            Assert.Equal(0, budget.UsedBytes);
        }
        finally { release.TrySetResult(); }
    }

    [Fact]
    public async Task DeferredTlsAlertsAndFlushPreserveBothEarlierBatchesAndLaterRecords()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var entered = NewSignal();
        var release = NewSignal();
        using var output = new MemoryStream();
        int writes = 0, active = 0;
        using var transport = new FrameWriteStream(async (bytes, token) =>
        {
            Assert.Equal(1, Interlocked.Increment(ref active));
            try
            {
                if (Interlocked.Increment(ref writes) == 1)
                {
                    entered.TrySetResult();
                    await release.Task.WaitAsync(token);
                }
                await output.WriteAsync(bytes, token);
            }
            finally { Interlocked.Decrement(ref active); }
        });
        var budget = new SendBufferBudget(32768);
        using var wire = new TlsRecordBatchStream(transport, budget);
        byte[] alert = [21, 3, 3, 0, 2, 1, 0];
        try
        {
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(1), deadline.Token);
            Task first = await wire.EndBatchDeferredAsync(deadline.Token);
            await entered.Task.WaitAsync(deadline.Token);
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(2), deadline.Token);
            var alertWrite = wire.WriteAsync(alert, deadline.Token).AsTask();
            var laterWrite = wire.WriteAsync(DeferredRecord(3), deadline.Token).AsTask();
            Assert.False(alertWrite.IsCompleted);
            Assert.False(laterWrite.IsCompleted);
            release.TrySetResult();
            await Task.WhenAll(first, alertWrite, laterWrite).WaitAsync(deadline.Token);
            await wire.FlushAsync(deadline.Token);
            await wire.EndBatchAsync(true, deadline.Token);
            await wire.DrainDeferredAsync(deadline.Token);
            Assert.Equal(DeferredRecord(1).Concat(DeferredRecord(2)).Concat(alert).Concat(DeferredRecord(3)), output.ToArray());
            Assert.Equal(output.Length, wire.Committed);
            Assert.Equal(4, wire.TransportWrites);
            Assert.Equal(0, budget.UsedBytes);
        }
        finally { release.TrySetResult(); }
    }

    [Fact]
    public async Task DeferredTlsFailedPrefixNeverRetriesOrConfirmsAndReleasesTheUnsubmittedBatch()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var entered = NewSignal();
        var release = NewSignal();
        var pool = new TrackingFramePool();
        var budget = new SendBufferBudget(2 * (16384 + TrackingFramePool.ExtraBytes));
        using var output = new MemoryStream();
        int writes = 0;
        using var transport = new FrameWriteStream(async (bytes, token) =>
        {
            Interlocked.Increment(ref writes);
            entered.TrySetResult();
            await release.Task.WaitAsync(token);
            await output.WriteAsync(bytes[..3], token);
            throw new IOException("Synthetic partial transport write.");
        });
        using var wire = new TlsRecordBatchStream(transport, budget, pool);
        try
        {
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(1), deadline.Token);
            Task first = await wire.EndBatchDeferredAsync(deadline.Token);
            await entered.Task.WaitAsync(deadline.Token);
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(2), deadline.Token);
            var second = wire.EndBatchDeferredAsync(deadline.Token).AsTask();
            release.TrySetResult();
            await Assert.ThrowsAsync<IOException>(() => first);
            await Assert.ThrowsAsync<IOException>(() => second);
            await Assert.ThrowsAsync<IOException>(() => wire.DrainDeferredAsync(deadline.Token).AsTask());
            Assert.False(wire.TryBeginBatch());
            Assert.Equal(3, output.Length);
            Assert.Equal(1, writes);
            Assert.Equal(0, wire.Committed);
            Assert.Equal(0, wire.TransportWrites);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0, pool.InvalidReturns);
            Assert.Equal(0, budget.UsedBytes);
        }
        finally { release.TrySetResult(); }
    }

    [Fact]
    public async Task DeferredTlsCanceledHandoffStillOwnsAndReturnsTheProducingBatch()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var canceled = new CancellationTokenSource();
        var entered = NewSignal();
        var release = NewSignal();
        var pool = new TrackingFramePool();
        var budget = new SendBufferBudget(2 * (16384 + TrackingFramePool.ExtraBytes));
        using var transport = new FrameWriteStream(async (_, token) =>
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(token);
        });
        using var wire = new TlsRecordBatchStream(transport, budget, pool);
        try
        {
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(1), deadline.Token);
            Task first = await wire.EndBatchDeferredAsync(deadline.Token);
            await entered.Task.WaitAsync(deadline.Token);
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(2), deadline.Token);
            await canceled.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wire.EndBatchDeferredAsync(canceled.Token).AsTask());
            Assert.Equal(1, pool.Outstanding);
            Assert.False(wire.TryBeginBatch());
            release.TrySetResult();
            await first.WaitAsync(deadline.Token);
            Assert.Equal(6, wire.Committed);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0, pool.InvalidReturns);
            Assert.Equal(0, budget.UsedBytes);
        }
        finally { release.TrySetResult(); }
    }

    [Fact]
    public async Task DeferredTlsDisposalCancelsTheSenderBeforeReturningItsLiveBuffer()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var entered = NewSignal();
        var exited = NewSignal();
        var pool = new TrackingFramePool();
        var budget = new SendBufferBudget(2 * (16384 + TrackingFramePool.ExtraBytes));
        using var transport = new FrameWriteStream(async (bytes, token) =>
        {
            entered.TrySetResult();
            try { await Task.Delay(Timeout.InfiniteTimeSpan, token); }
            finally
            {
                Assert.Equal(DeferredRecord(1), bytes.ToArray());
                exited.TrySetResult();
            }
        });
        var wire = new TlsRecordBatchStream(transport, budget, pool);
        Assert.True(wire.TryBeginBatch());
        await wire.WriteAsync(DeferredRecord(1), deadline.Token);
        Task first = await wire.EndBatchDeferredAsync(deadline.Token);
        await entered.Task.WaitAsync(deadline.Token);
        Assert.True(wire.TryBeginBatch());
        await wire.WriteAsync(DeferredRecord(2), deadline.Token);
        wire.Dispose();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        Assert.True(exited.Task.IsCompletedSuccessfully);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(0, wire.DeferredInFlight);
        Assert.Equal(0, wire.Committed);
    }

    [Fact]
    public async Task DeferredTlsSenderHasATenSecondSubmissionDeadline()
    {
        using var transport = new FrameWriteStream(async (_, token) => await Task.Delay(Timeout.InfiniteTimeSpan, token));
        var budget = new SendBufferBudget(16384);
        using var wire = new TlsRecordBatchStream(transport, budget);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<Tongyan.Vpn.Daemon.Models.TunnelConnection>(registry.Start(User, "source", out _));
        wire.BindConnection(session);
        try
        {
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(DeferredRecord(1));
            Task receipt = await wire.EndBatchDeferredAsync(default);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => receipt.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.Equal("tls-send-timeout", session.Reason);
            Assert.False(wire.TryBeginBatch());
            Assert.Equal(0, budget.UsedBytes);
            Assert.Equal(0, wire.Committed);
        }
        finally { await registry.FinishAsync(session); }
    }

    [Fact]
    public async Task DeferredTls12RealEncryptionPreservesEightRecordBatchesAndBidirectionalData()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        var forward = new Pipe();
        var reverse = new Pipe();
        using var toClient = reverse.Writer.AsStream();
        var groups = new System.Collections.Concurrent.ConcurrentQueue<int>();
        bool observe = false;
        using var recorder = new FrameWriteStream(async (bytes, ct) =>
        {
            if (Volatile.Read(ref observe)) groups.Enqueue(CountTlsRecords(bytes.Span));
            await toClient.WriteAsync(bytes, ct);
        });
        using var serverTransport = new TlsBootstrapTests.Duplex(recorder, forward.Reader.AsStream());
        using var clientTransport = new TlsBootstrapTests.Duplex(forward.Writer.AsStream(), reverse.Reader.AsStream());
        var budget = new SendBufferBudget(32768);
        using var wire = new TlsRecordBatchStream(serverTransport, budget);
        using var certificate = VpnStore.CreateSelfSigned("unit.test");
        await using var server = new SslStream(wire, leaveInnerStreamOpen: true);
        await using var client = new SslStream(clientTransport, false, (_, peer, _, _) =>
            peer?.GetCertHashString() == certificate.GetCertHashString());
        await Task.WhenAll(server.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = certificate, EnabledSslProtocols = SslProtocols.Tls12
        }, token), client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "unit.test", EnabledSslProtocols = SslProtocols.Tls12
        }, token));
        Volatile.Write(ref observe, true);
        byte[][] frames = Enumerable.Range(0, 17).Select(index => CstpCodec.Encode(CstpFrameType.Data,
            Enumerable.Repeat((byte)index, 100).ToArray())).ToArray();
        var receiving = Task.Run(async () =>
        {
            foreach (var expected in frames)
            {
                byte[] actual = new byte[expected.Length];
                await client.ReadExactlyAsync(actual, token);
                Assert.Equal(expected, actual);
            }
        }, token);
        var receipts = new List<Task>();
        for (int index = 0; index < frames.Length;)
        {
            Assert.True(wire.TryBeginBatch());
            for (int count = 0; count < 8 && index < frames.Length; count++, index++)
                await server.WriteAsync(frames[index], token);
            receipts.Add(await wire.EndBatchDeferredAsync(token));
        }
        await Task.WhenAll(receipts).WaitAsync(token);
        await receiving.WaitAsync(token);
        await wire.DrainDeferredAsync(token);
        Assert.Equal(new[] { 8, 8, 1 }, groups.ToArray());
        byte[] reply = CstpCodec.Encode(CstpFrameType.DpdRequest, [3, 7]);
        await client.WriteAsync(reply, token);
        byte[] request = new byte[reply.Length];
        await server.ReadExactlyAsync(request, token);
        Assert.Equal(reply, request);
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(wire.Produced, wire.Committed);
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    private static byte[] DeferredRecord(byte marker) => [23, 3, 3, 0, 1, marker];
}
