using System.Diagnostics;
using System.Security.Cryptography;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Protocol;

namespace Tongyan.Vpn.Daemon.Workers;

internal interface IDtlsTrialBatchDataPath : IDtlsTrialDataPath
{
    bool CanBatch { get; }
    // 同步借用 2..4 个内层 IP 包。逐包公布已提交或拥塞丢弃，确定未提交的后缀保留 UseTls。
    void SendBatch(ReadOnlySpan<ReadOnlyMemory<byte>> payloads, Span<DtlsSendResult> results);
}

// 唯一 CSTP 写者拥有整个实例。排队帧仍逐个归还，套接字部分提交时用这些完整明文帧走 TLS。
internal sealed class CstpDtlsBatch(TunnelConnection connection, IDtlsTrialBatchDataPath dtls,
    Action<int> recordSent) : IDisposable
{
    internal const int MaxPackets = 4;
    private readonly int stride = CstpCodec.HeaderSize + connection.Group.Mtu;
    private readonly ReadOnlyMemory<byte>[] payloads = new ReadOnlyMemory<byte>[MaxPackets];
    private readonly DtlsSendResult[] results = new DtlsSendResult[MaxPackets];
    private byte[]? storage;
    private int count;

    internal bool TryStart()
    {
        if (!dtls.CanBatch)
        {
            // 写者在切出试验档后首次取帧时交还容量；会话关闭也走相同的幂等收尾。
            Dispose();
            return false;
        }
        return connection.NextOutboundIsData &&
            (storage != null || connection.TryRentSendScratch(stride * MaxPackets, out storage));
    }

    internal async ValueTask SendAsync(OutboundFrame first, Stream writer, CancellationToken token)
    {
        try
        {
            Gather(first, token);
            token.ThrowIfCancellationRequested();
            try
            {
                if (count == 1) results[0] = dtls.TrySendData(payloads[0].Span);
                else dtls.SendBatch(payloads.AsSpan(0, count), results.AsSpan(0, count));
            }
            finally
            {
                // 即使出现未预期异常，也须计入已经确认提交的前缀；异常退出绝不猜测剩余帧是否已发。
                for (int i = 0; i < count; i++)
                {
                    if (results[i] == DtlsSendResult.Sent) recordSent(payloads[i].Length);
                    else if (results[i] == DtlsSendResult.Dropped) connection.Drop("dtls-send-pressure");
                }
            }
            for (int i = 0; i < count; i++)
            {
                if (results[i] != DtlsSendResult.UseTls) continue;
                token.ThrowIfCancellationRequested();
                var original = storage!.AsMemory(i * stride, CstpCodec.HeaderSize + payloads[i].Length);
                long started = Stopwatch.GetTimestamp();
                try { await writer.WriteAsync(original, token); }
                finally { connection.RecordDetachedTlsWrite(Stopwatch.GetTimestamp() - started); }
                recordSent(payloads[i].Length);
            }
        }
        finally
        {
            for (int i = 0; i < count; i++)
            {
                CryptographicOperations.ZeroMemory(storage!.AsSpan(i * stride, CstpCodec.HeaderSize + payloads[i].Length));
                payloads[i] = default;
            }
            count = 0;
        }
    }

    private void Gather(OutboundFrame frame, CancellationToken token)
    {
        while (true)
        {
            try
            {
                token.ThrowIfCancellationRequested();
                int slot = count * stride;
                frame.Bytes.Span.CopyTo(storage!.AsSpan(slot, stride));
                payloads[count] = storage.AsMemory(slot + CstpCodec.HeaderSize, frame.PayloadLength);
                results[count++] = DtlsSendResult.UseTls;
            }
            catch
            {
                connection.ReturnOutbound(frame);
                throw;
            }
            if (count == MaxPackets)
            {
                connection.ReturnOutbound(frame);
                return;
            }
            if (!connection.ReturnOutboundAndTryReadNextData(frame, token, out frame)) return;
        }
    }

    public void Dispose()
    {
        if (storage == null) return;
        connection.ReturnSendScratch(storage, stride * MaxPackets);
        storage = null;
    }
}
