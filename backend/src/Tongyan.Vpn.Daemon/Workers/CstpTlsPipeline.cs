using System.Diagnostics;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;

namespace Tongyan.Vpn.Daemon.Workers;

// 只允许唯一 TLS 写者提前加密一批；发送者不触碰 SslStream，只按序提交已产生的密文。
// 两档共用同一 DATA 总额度。明文归还后，额度保留到成功确认或失败清理。
internal sealed class CstpTlsPipeline(TunnelConnection connection, TlsRecordBatchStream wire,
    Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> encrypt, Action<int> recordSent)
{
    private const int FramesPerBatch = 8;
    private readonly Batch[] batches = [new(), new()];

    internal async Task SendAsync(OutboundFrame first, CancellationToken token)
    {
        int index = 0;
        Batch current = batches[index];
        Batch? previous = null;
        bool activeBatch = true; // 调用者已经取得首批密文租约和首帧。
        OutboundFrame frame = first;
        try
        {
            while (true)
            {
                while (true)
                {
                    long start = Stopwatch.GetTimestamp();
                    try
                    {
                        token.ThrowIfCancellationRequested();
                        await encrypt(frame.Bytes, token);
                        current.Ends[current.Count] = wire.Produced;
                        current.Lengths[current.Count++] = frame.PayloadLength;
                    }
                    catch
                    {
                        connection.ReturnOutbound(frame, Stopwatch.GetTimestamp() - start);
                        throw;
                    }
                    long elapsed = Stopwatch.GetTimestamp() - start;
                    // 控制帧不预取；它始终位于全部先前 DATA 提交完成后的原 FIFO 位置。
                    if (current.Count == FramesPerBatch || !wire.PipelineEnabled || connection.TlsBatchFrameLimit != FramesPerBatch)
                    {
                        connection.ReturnOutboundEncrypted(frame, elapsed);
                        break;
                    }
                    if (!connection.ReturnOutboundEncryptedAndTryReadNext(frame, elapsed, token, out frame, dataOnly: true)) break;
                }

                if (previous != null) await ConfirmAsync(previous);
                // 封批之后所有权交给底层流；包括异常在内，底层负责归还封存的租约。
                activeBatch = false;
                current.Submission = await wire.EndBatchDeferredAsync(token);
                previous = current;
                index ^= 1;
                current = batches[index];

                if (!wire.PipelineEnabled || connection.TlsBatchFrameLimit != FramesPerBatch ||
                    token.IsCancellationRequested || !connection.NextOutboundIsData || connection.OutboundCount < 2 ||
                    !wire.TryBeginBatch(FramesPerBatch, out _)) break;
                activeBatch = true;
                // 配额或资格可在租用与出队之间撤销；空批仅归还，不跨空闲等待持有额外内存。
                if (!connection.TryReadNextTlsBatch(FramesPerBatch, out frame)) break;
            }
        }
        finally
        {
            try
            {
                if (activeBatch) await wire.EndBatchAsync(current.Count == 0, CancellationToken.None);
            }
            finally
            {
                try { if (previous != null) await ConfirmAsync(previous); }
                finally { Confirm(current); }
            }
        }
    }

    private async Task ConfirmAsync(Batch batch)
    {
        try { if (batch.Submission != null) await batch.Submission; }
        finally { Confirm(batch); }
    }

    private void Confirm(Batch batch)
    {
        int count = batch.Count;
        if (count == 0) return;
        long confirmed = wire.Committed;
        int bytes = 0;
        for (int i = 0; i < count && batch.Ends[i] <= confirmed; i++) bytes += batch.Lengths[i];
        batch.Count = 0;
        batch.Submission = null;
        if (bytes != 0) recordSent(bytes);
        connection.CompleteEncryptedData(count);
    }

    private sealed class Batch
    {
        internal readonly long[] Ends = new long[FramesPerBatch];
        internal readonly int[] Lengths = new int[FramesPerBatch];
        internal int Count;
        internal Task? Submission;
    }
}
