using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net.Sockets;
using System.Threading.Channels;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;

namespace Tongyan.Vpn.Daemon.Common;

// 位于 SslStream 下方。仅在已经有 DATA 积压时复制完整 TLS 1.2 应用记录；握手、告警和其他写立即提交。
// 所有底层写共享门闩，使读侧触发的 TLS 告警也在先前产生的密文之后发送。
internal sealed class TlsRecordBatchStream(Stream transport, SendBufferBudget? bufferBudget = null,
    ArrayPool<byte>? bufferPool = null) : Stream
{
    internal const int MaxFrames = 16;
    private const int DefaultFrames = 8;
    private const int BufferBytesPerFrame = 2 * 1024;
    private readonly SendBufferBudget budget = bufferBudget ?? SendBufferBudget.ProcessWide;
    private readonly ArrayPool<byte> pool = bufferPool ?? ArrayPool<byte>.Shared;
    private readonly SemaphoreSlim writeGate = new(1, 1);
    private byte[]? pending;
    private int capacity;
    private int used;
    private int maxSubmitted;
    private volatile bool faulted;
    private long produced, committed, transportWrites, reusedBatchLeases;
    private TunnelConnection? connection;
    private volatile bool reuseBatchLease;
    private volatile bool pipelineEnabled;
    internal bool PipelineEnabled { get => pipelineEnabled; set => pipelineEnabled = value; }
    private readonly CancellationTokenSource senderStop = new();
    private Channel<TlsBatchSubmission>? submissions;
    private Task? sender;
    private Task deferred = Task.CompletedTask;
    private long deferredBatchCount;
    private int deferredInFlight, deferredPeakInFlight, disposed;
    internal long DeferredBatchCount => Interlocked.Read(ref deferredBatchCount);
    internal int DeferredInFlight => Volatile.Read(ref deferredInFlight);
    internal int DeferredPeakInFlight => Volatile.Read(ref deferredPeakInFlight);
    internal bool ReuseBatchLease
    {
        get => reuseBatchLease;
        set => reuseBatchLease = value;
    }
    internal Socket? TransportSocket => (transport as NetworkStream)?.Socket;
    internal long Produced => Interlocked.Read(ref produced);
    internal long Committed => Interlocked.Read(ref committed);
    internal long TransportWrites => Interlocked.Read(ref transportWrites);
    internal long ReusedBatchLeases => Interlocked.Read(ref reusedBatchLeases);
    internal void RecordBatchLeaseReuse() => Interlocked.Increment(ref reusedBatchLeases);

    // CONNECT 完成之后绑定会话，让读侧 TLS 告警与写侧数据的真实提交均可观测。
    internal void BindConnection(TunnelConnection session) => Volatile.Write(ref connection, session);

    internal bool TryBeginBatch() => TryBeginBatch(DefaultFrames, out _);

    internal bool TryBeginBatch(int requestedFrames, out int batchFrames)
    {
        batchFrames = 0;
        if (requestedFrames is not (DefaultFrames or MaxFrames)) throw new ArgumentOutOfRangeException(nameof(requestedFrames));
        if (!writeGate.Wait(0)) return false;
        try
        {
            if (faulted || pending != null) return false;
            int frames = requestedFrames;
            if (!budget.TryRent(pool, frames * BufferBytesPerFrame, out var bytes))
            {
                // 试验档优先给其他会话保留相同的进程预算；仍能租到原规格时继续按八帧提交。
                if (frames == DefaultFrames || !budget.TryRent(pool, DefaultFrames * BufferBytesPerFrame, out bytes)) return false;
                frames = DefaultFrames;
            }
            pending = bytes;
            capacity = frames * BufferBytesPerFrame;
            batchFrames = frames;
            return true;
        }
        finally { writeGate.Release(); }
    }

    internal async ValueTask EndBatchAsync(bool submit, CancellationToken token) =>
        _ = await EndBatchAsync(submit, token, reuseIfAvailable: false);

    internal async ValueTask<bool> EndBatchAsync(bool submit, CancellationToken token, bool reuseIfAvailable)
    {
        // 即使用户已取消也必须取得门闩来归还租约。传输失败可能已部分写入，禁止重发该段密文。
        await writeGate.WaitAsync();
        bool retained = false;
        try
        {
            if (pending == null) throw new InvalidOperationException("No active TLS record batch.");
            if (submit)
            {
                await AwaitDeferredUnderGateAsync(token).ConfigureAwait(false);
                await SubmitPendingAsync(TlsWriterProbe.WireWriteKind.BatchEnd, token);
            }
            else faulted = true;
            // 已确认提交的前缀不会再次发送。只在还有一份同规格余量时把当前租约交给相邻批。
            retained = submit && reuseIfAvailable && reuseBatchLease && !token.IsCancellationRequested &&
                budget.LimitBytes - budget.UsedBytes >= pending.Length;
            return retained;
        }
        catch { faulted = true; throw; }
        finally
        {
            // 提前提交会将 used 归零。曾写入的最长前缀和当前仍待提交的前缀都要擦除。
            if (!retained)
            {
                if (pending != null) budget.Return(pool, pending, Math.Max(used, maxSubmitted));
                pending = null;
                capacity = 0;
                used = 0;
                maxSubmitted = 0;
            }
            writeGate.Release();
        }
    }

    // 一个后台发送者最多持有一批，生产者可同时填充另一批。移交第二批前必须等待第一批退出，
    // 不能因通道有空槽而额外保留第三批，也不能持有生产门闩阻止后台发送结束。
    internal async ValueTask<Task> EndBatchDeferredAsync(CancellationToken token)
    {
        // 与同步封批保持相同契约：即便取消，也先接管生产槽并保证本次封批归还它。
        await writeGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (pending == null) throw new InvalidOperationException("No active TLS record batch.");
            await AwaitDeferredUnderGateAsync(token).ConfigureAwait(false);
            if (faulted) throw new IOException("TLS transport write failed.");
            token.ThrowIfCancellationRequested();
            if (used == 0)
            {
                ReleasePendingUnderGate();
                return Task.CompletedTask;
            }
            EnsureSenderUnderGate();
            var batch = new TlsBatchSubmission(pending, used, Math.Max(used, maxSubmitted), produced, token);
            // 在门闩内先清空生产槽，再移交所有权。失败时仍由当前调用归还，成功后只有发送者可归还。
            pending = null;
            capacity = used = maxSubmitted = 0;
            deferred = batch.Completion.Task;
            Interlocked.Increment(ref deferredInFlight);
            Volatile.Write(ref deferredPeakInFlight, 1);
            if (!submissions!.Writer.TryWrite(batch))
            {
                Interlocked.Decrement(ref deferredInFlight);
                budget.Return(pool, batch.Buffer, batch.ClearLength);
                var error = new IOException("TLS sender is closed.");
                batch.Completion.TrySetException(error);
                throw error;
            }
            Interlocked.Increment(ref deferredBatchCount);
            return deferred;
        }
        catch
        {
            faulted = true;
            ReleasePendingUnderGate();
            throw;
        }
        finally { writeGate.Release(); }
    }

    internal async ValueTask DrainDeferredAsync(CancellationToken token)
    {
        await writeGate.WaitAsync(token).ConfigureAwait(false);
        try { await AwaitDeferredUnderGateAsync(token).ConfigureAwait(false); }
        finally { writeGate.Release(); }
    }

    private async ValueTask AwaitDeferredUnderGateAsync(CancellationToken token) =>
        await deferred.WaitAsync(token).ConfigureAwait(false);

    private void EnsureSenderUnderGate()
    {
        if (sender != null) return;
        submissions = Channel.CreateBounded<TlsBatchSubmission>(new BoundedChannelOptions(1)
        {
            SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false
        });
        // 独立发送者不继承 TLS 加密者的 AsyncLocal 阶段，避免把并行发送误记到加密者身上。
        if (ExecutionContext.IsFlowSuppressed()) sender = Task.Run(SendDeferredAsync);
        else
        {
            using var flow = ExecutionContext.SuppressFlow();
            sender = Task.Run(SendDeferredAsync);
        }
    }

    private async Task SendDeferredAsync()
    {
        try
        {
            await foreach (var batch in submissions!.Reader.ReadAllAsync(senderStop.Token).ConfigureAwait(false))
            {
                Exception? failure = null;
                try
                {
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(batch.Cancellation, senderStop.Token);
                    deadline.CancelAfter(TimeSpan.FromSeconds(10));
                    // 整批成功才推进已提交终点。Stream 的部分写入异常不提供可信前缀，禁止重发。
                    try
                    {
                        deadline.Token.ThrowIfCancellationRequested();
                        await WriteDeferredTransportAsync(batch, deadline.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (deadline.IsCancellationRequested &&
                        !batch.Cancellation.IsCancellationRequested && !senderStop.IsCancellationRequested)
                    {
                        // 只有后台提交自身到期才记录超时。保留取消异常合同，避免误报为客户端主动断开。
                        Volatile.Read(ref connection)?.SetReason("tls-send-timeout");
                        throw;
                    }
                    Interlocked.Increment(ref transportWrites);
                    Interlocked.Exchange(ref committed, batch.EndOffset);
                }
                catch (Exception error) { failure = error; faulted = true; }
                finally
                {
                    try { budget.Return(pool, batch.Buffer, batch.ClearLength); }
                    catch (Exception error) { failure ??= error; faulted = true; }
                    Interlocked.Decrement(ref deferredInFlight);
                }
                if (failure == null) batch.Completion.TrySetResult();
                else
                {
                    batch.Completion.TrySetException(failure);
                    submissions.Writer.TryComplete(failure);
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (senderStop.IsCancellationRequested) { }
        finally
        {
            // 关闭可能发生在已移交、尚未由后台取出时；仍只有发送者归还该租约并完成通知。
            while (submissions!.Reader.TryRead(out var abandoned))
            {
                try { budget.Return(pool, abandoned.Buffer, abandoned.ClearLength); }
                finally
                {
                    Interlocked.Decrement(ref deferredInFlight);
                    abandoned.Completion.TrySetCanceled(senderStop.Token);
                }
            }
        }
    }

    private async ValueTask WriteDeferredTransportAsync(TlsBatchSubmission batch, CancellationToken token)
    {
        var operation = WriteTransportAsync(batch.Buffer.AsMemory(0, batch.Length), TlsWriterProbe.WireWriteKind.BatchEnd, token);
        if (operation.IsCompletedSuccessfully)
        {
            await operation.ConfigureAwait(false);
            return;
        }
        Task writing = operation.AsTask();
        try { await writing.WaitAsync(token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // 超时/取消时关闭底层连接使真实网络写退出；退出前不能擦除或重租其正在引用的数组。
            faulted = true;
            transport.Dispose();
            try { await writing.ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
    }

    private void ReleasePendingUnderGate()
    {
        var bytes = pending;
        int clearLength = Math.Max(used, maxSubmitted);
        pending = null;
        capacity = used = maxSubmitted = 0;
        if (bytes != null) budget.Return(pool, bytes, clearLength);
    }

    private async ValueTask SubmitPendingAsync(TlsWriterProbe.WireWriteKind kind, CancellationToken token)
    {
        if (faulted) throw new IOException("TLS transport write failed.");
        if (used == 0) return;
        long endOffset = produced;
        await WriteTransportAsync(pending.AsMemory(0, used), kind, token);
        Interlocked.Increment(ref transportWrites);
        Interlocked.Exchange(ref committed, endOffset);
        maxSubmitted = Math.Max(maxSubmitted, used);
        used = 0;
    }

    private ValueTask WriteTransportAsync(ReadOnlyMemory<byte> bytes, TlsWriterProbe.WireWriteKind kind,
        CancellationToken token)
    {
        var probe = Volatile.Read(ref connection)?.WriterProbe;
        return probe == null ? transport.WriteAsync(bytes, token) : ObserveWriteAsync(bytes, kind, probe, token);
    }

    private async ValueTask ObserveWriteAsync(ReadOnlyMemory<byte> bytes, TlsWriterProbe.WireWriteKind kind,
        TlsWriterProbe probe, CancellationToken token)
    {
        // 读侧也可能提交告警。它占用底层流，不能把独立的 CSTP 写者标为正在提交。
        bool onWriter = ReferenceEquals(TlsWriterProbe.CurrentWriter, probe);
        var previous = onWriter ? probe.SetWriterPhase(TlsWriterProbe.WriterStage.SocketSubmit) : default;
        long start = Stopwatch.GetTimestamp();
        long pendingSince = 0;
        try
        {
            var write = transport.WriteAsync(bytes, token);
            if (kind == TlsWriterProbe.WireWriteKind.BatchEnd)
            {
                long returned = Stopwatch.GetTimestamp();
                if (!write.IsCompleted) pendingSince = returned;
                probe.RecordBatchSendCall(returned - start);
            }
            await write;
        }
        finally
        {
            // 挂起到恢复包括调度延迟；它不能直接换算为远端 ACK 的等待时间。
            long end = Stopwatch.GetTimestamp();
            if (onWriter) probe.SetWriterPhase(previous);
            probe.RecordWireWrite(kind, end - start);
            if (pendingSince != 0) probe.RecordBatchSendPending(end - pendingSince);
        }
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken token = default)
    {
        var entered = writeGate.WaitAsync(token);
        return entered.IsCompletedSuccessfully ? WriteUnderGate(bytes, token) : WaitAndWriteAsync(entered, bytes, token);
    }

    private async ValueTask WaitAndWriteAsync(Task entered, ReadOnlyMemory<byte> bytes, CancellationToken token)
    {
        await entered;
        await WriteUnderGate(bytes, token);
    }

    private ValueTask WriteUnderGate(ReadOnlyMemory<byte> bytes, CancellationToken token)
    {
        try
        {
            if (faulted) throw new IOException("TLS transport write failed.");
            var record = bytes.Span;
            if (pending != null && bytes.Length <= capacity - used && record.Length >= 5
                && record[0] == 23 && record[1] == 3 && record[2] == 3
                && BinaryPrimitives.ReadUInt16BigEndian(record[3..]) == record.Length - 5)
            {
                record.CopyTo(pending.AsSpan(used));
                used += record.Length;
                produced += record.Length;
            }
            else return WriteThroughAndReleaseAsync(bytes, token);
        }
        catch (Exception error)
        {
            faulted = true;
            writeGate.Release();
            return ValueTask.FromException(error);
        }
        // 合批只复制密文，直接交还门闩；真正的传输由异步写在完成或失败时交还。
        writeGate.Release();
        return ValueTask.CompletedTask;
    }

    private async ValueTask WriteThroughAndReleaseAsync(ReadOnlyMemory<byte> bytes, CancellationToken token)
    {
        try
        {
            await AwaitDeferredUnderGateAsync(token).ConfigureAwait(false);
            var kind = pending is null ? TlsWriterProbe.WireWriteKind.Direct : TlsWriterProbe.WireWriteKind.DuringBatch;
            await SubmitPendingAsync(kind, token);
            await WriteTransportAsync(bytes, kind, token);
            Interlocked.Increment(ref transportWrites);
            produced += bytes.Length;
            Interlocked.Exchange(ref committed, produced);
        }
        catch { faulted = true; throw; }
        finally { writeGate.Release(); }
    }

    public override async Task FlushAsync(CancellationToken token)
    {
        await writeGate.WaitAsync(token);
        try
        {
            await AwaitDeferredUnderGateAsync(token).ConfigureAwait(false);
            await SubmitPendingAsync(TlsWriterProbe.WireWriteKind.DuringBatch, token);
            await transport.FlushAsync(token);
        }
        catch { faulted = true; throw; }
        finally { writeGate.Release(); }
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token) =>
        WriteAsync(buffer.AsMemory(offset, count), token).AsTask();
    public override void Flush() => FlushAsync(CancellationToken.None).GetAwaiter().GetResult();
    public override bool CanRead => transport.CanRead;
    public override bool CanWrite => transport.CanWrite;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => transport.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) => transport.ReadAsync(buffer, token);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token) =>
        transport.ReadAsync(buffer, offset, count, token);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref disposed, 1) == 0)
        {
            faulted = true;
            senderStop.Cancel();
            submissions?.Writer.TryComplete();
            transport.Dispose();
            // 先让正在引用密文的发送者退出，再归还尚未移交的生产槽。
            try { sender?.GetAwaiter().GetResult(); } catch (Exception) { }
            writeGate.Wait();
            try { ReleasePendingUnderGate(); }
            finally { writeGate.Release(); senderStop.Dispose(); }
        }
        base.Dispose(disposing);
    }
}
