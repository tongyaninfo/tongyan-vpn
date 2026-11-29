using System.Buffers;
using System.Diagnostics;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;

namespace Tongyan.Vpn.Daemon.Workers;

internal enum DtlsSendResult { UseTls, Sent, Dropped }

// 已发送与临时拥塞丢弃都消费本包；只有通道返回 UseTls 时才交给 TLS。负载仅在本次调用内有效。
internal interface IDtlsTrialDataPath
{
    DtlsSendResult TrySendData(ReadOnlySpan<byte> payload);
    void ObserveTlsData();
}

internal static class CstpTransfer
{
    internal static async Task RunAsync(Stream reader, Stream writer, ITunnelDevice device,
        TunnelConnection connection, TunnelRegistry registry, CancellationToken host, ArrayPool<byte>? receivePool = null,
        TlsRecordBatchStream? tlsBatches = null, IDtlsTrialDataPath? dtls = null, bool tlsWriterTrial = false)
    {
        using var life = CancellationTokenSource.CreateLinkedTokenSource(host, connection.Stop.Token);
        life.CancelAfter(TimeSpan.FromMinutes(connection.Group.SessionTimeoutMinutes));
        if (tlsWriterTrial) tlsBatches?.BindConnection(connection);
        Task[] tasks = [ReceiveAsync(), SendAsync(), ProbeAsync()];
        try
        {
            Task first = await Task.WhenAny(tasks);
            await first;
        }
        finally
        {
            if (host.IsCancellationRequested) connection.SetReason("server-shutdown");
            else if (life.IsCancellationRequested) connection.SetReason("session-timeout");
            connection.CloseOutbound();
            await life.CancelAsync();
            try { await Task.WhenAll(tasks); } catch (Exception) { /* 首个错误决定会话结论。 */ }
        }

        async Task ReceiveAsync()
        {
            var pool = receivePool ?? ArrayPool<byte>.Shared;
            // 单一读者持有这块缓冲。解出帧头后负载可覆盖帧头，异步发出的 DPD 和互访包均在入队时复制。
            byte[] buffer = pool.Rent(Math.Max(connection.Group.Mtu, CstpCodec.HeaderSize));
            try
            {
                var header = buffer.AsMemory(0, CstpCodec.HeaderSize);
                while (!life.IsCancellationRequested)
                {
                    await reader.ReadExactlyAsync(header, life.Token);
                    if (!CstpCodec.TryReadHeader(header.Span, connection.Group.Mtu, out var type, out int length, out var error))
                        throw InvalidFrame(error.ToString());
                    var payload = buffer.AsMemory(0, length);
                    await reader.ReadExactlyAsync(payload, life.Token);
                    life.Token.ThrowIfCancellationRequested();
                    Interlocked.Exchange(ref connection.LastHeard, Environment.TickCount64);
                    switch (type)
                    {
                        case CstpFrameType.Data:
                            dtls?.ObserveTlsData();
                            // CONNECT 可协商比宿主 TUN 更小的 MTU。让 TCP 对端按本会话可交付的大小回包。
                            Ipv4TcpMss.TryClamp(payload.Span, connection.Group.Mtu);
                            registry.RouteFromClient(connection, payload.Span, device);
                            break;
                        case CstpFrameType.DpdRequest:
                            if (!QueueControl(CstpFrameType.DpdResponse, payload.Span)) return;
                            break;
                        case CstpFrameType.DpdResponse:
                        case CstpFrameType.KeepAlive:
                            break;
                        case CstpFrameType.Disconnect:
                        case CstpFrameType.Terminate:
                            return;
                        default:
                            // 当前未协商压缩，压缩数据不得转发。
                            throw InvalidFrame("unnegotiated-compression");
                    }
                }
            }
            finally { pool.Return(buffer, clearArray: true); }
        }

        InvalidDataException InvalidFrame(string reason)
        {
            connection.RejectFrame(reason);
            return new InvalidDataException("Invalid CSTP frame.");
        }

        bool QueueControl(CstpFrameType type, ReadOnlySpan<byte> payload)
        {
            var result = connection.QueueOutbound(type, payload);
            // 收尾时队列可能已经封闭；只有真实拥塞才覆盖默认断开原因。
            if (result is OutboundQueueResult.Full or OutboundQueueResult.BudgetExceeded) connection.SetReason("backpressure");
            return result == OutboundQueueResult.Accepted;
        }

        async Task SendAsync()
        {
            // 仅试验会话安装一次写者上下文；探针可在线启停，读侧的 TLS 告警不会继承这里的阶段。
            using IDisposable? writerContext = tlsWriterTrial ? TlsWriterProbe.EnterWriterContext(connection) : null;
            // 记录本批每帧密文的结束位置。底层提前提交（例如读侧发出 TLS 告警）后又失败时，
            // 仍只把确认完整提交的帧计入流量。仅启用密文合批的会话分配这两个定长数组。
            var ends = tlsBatches == null ? null : new long[TlsRecordBatchStream.MaxFrames];
            var lengths = tlsBatches == null ? null : new int[TlsRecordBatchStream.MaxFrames];
            // 已放弃现场流水线试验。保留隔离回放入口，常规连接不分配其批次元数据。
            CstpTlsPipeline? pipeline = null;
            using var dtlsBatch = dtls is IDtlsTrialBatchDataPath candidate
                ? new CstpDtlsBatch(connection, candidate, RecordSentData) : null;
            while (await connection.WaitForOutboundAsync(life.Token))
            {
                if (!connection.TryReadOutbound(out var frame)) continue;
                while (true)
                {
                    if (dtls != null && frame.Type == CstpFrameType.Data)
                    {
                        bool batchReady;
                        try { batchReady = dtlsBatch?.TryStart() == true; }
                        catch { connection.ReturnOutbound(frame); throw; }
                        if (batchReady)
                        {
                            await dtlsBatch!.SendAsync(frame, writer, life.Token);
                            if (!connection.TryReadOutbound(out frame)) break;
                            continue;
                        }
                        DtlsSendResult result;
                        try
                        {
                            life.Token.ThrowIfCancellationRequested();
                            result = dtls.TrySendData(frame.Bytes.Span[CstpCodec.HeaderSize..]);
                            if (result == DtlsSendResult.Sent) RecordSentData(frame.PayloadLength);
                            else if (result == DtlsSendResult.Dropped) connection.Drop("dtls-send-pressure");
                        }
                        catch { connection.ReturnOutbound(frame); throw; }
                        if (result != DtlsSendResult.UseTls)
                        {
                            // UDP 已完成本包的处理。归还租约时略过 TLS 提交统计，不跨通道重发。
                            if (!connection.ReturnOutboundAndTryReadNext(frame, -1, life.Token, out frame)) break;
                            continue;
                        }
                    }
                    if (tlsBatches != null && frame.Type == CstpFrameType.Data && frame.HadQueuedSuccessor)
                    {
                        // 尝试租用密文缓冲时，这一帧已经由写者持有。分配异常也须交还在途租约。
                        bool started;
                        int batchFrames;
                        try { started = tlsBatches.TryBeginBatch(connection.TlsBatchFrameLimit, out batchFrames); }
                        catch { connection.ReturnOutbound(frame); throw; }
                        if (started)
                        {
                            if (dtls == null && tlsBatches.PipelineEnabled && batchFrames == 8)
                                await (pipeline ??= new CstpTlsPipeline(connection, tlsBatches, WriteFrameAsync, RecordSentData))
                                    .SendAsync(frame, life.Token);
                            else await SendBurstAsync(frame, tlsBatches, batchFrames, ends!, lengths!);
                            if (!connection.TryReadOutbound(out frame)) break;
                            continue;
                        }
                    }
                    long tlsWriteTicks = -1;
                    try
                    {
                        life.Token.ThrowIfCancellationRequested();
                        long start = Stopwatch.GetTimestamp();
                        try
                        {
                            // 每个完整 CSTP 帧独立写入 TLS；客户端按记录核对帧长。
                            await WriteFrameAsync(frame.Bytes, life.Token);
                        }
                        finally { tlsWriteTicks = Stopwatch.GetTimestamp() - start; }
                        if (frame.Type == CstpFrameType.Data) RecordSentData(frame.PayloadLength);
                    }
                    catch
                    {
                        connection.ReturnOutbound(frame, tlsWriteTicks);
                        throw;
                    }
                    if (!connection.ReturnOutboundAndTryReadNext(frame, tlsWriteTicks, life.Token, out var next)) break;
                    frame = next;
                }
            }
        }

        async ValueTask SendBurstAsync(OutboundFrame frame, TlsRecordBatchStream wire, int batchFrames, long[] ends, int[] lengths)
        {
            bool mayReuse = dtls == null;
            bool retained = false;
            try
            {
                while (true)
                {
                    // 每份密文租约最多供相邻两批使用。第二批照常归还，让其他繁忙会话重新争取额度。
                    retained = false;
                    int written = 0;
                    int writtenData = 0;
                    long lastWrite = 0;
                    bool submitting = false;
                    try
                    {
                        while (true)
                        {
                            bool data = frame.Type == CstpFrameType.Data;
                            long start = Stopwatch.GetTimestamp();
                            try
                            {
                                life.Token.ThrowIfCancellationRequested();
                                await WriteFrameAsync(frame.Bytes, life.Token);
                                lastWrite = Stopwatch.GetTimestamp() - start;
                                ends[written] = wire.Produced;
                                lengths[written++] = data ? frame.PayloadLength : 0;
                                if (data) writtenData++;
                            }
                            catch
                            {
                                connection.ReturnOutbound(frame, Stopwatch.GetTimestamp() - start);
                                throw;
                            }
                            // 控制帧在原 FIFO 位置立即结束本批。空队列不等待未来的 DATA。
                            if (!data || written == batchFrames)
                            {
                                connection.ReturnOutboundEncrypted(frame, lastWrite);
                                break;
                            }
                            if (!connection.ReturnOutboundEncryptedAndTryReadNext(frame, lastWrite, life.Token, out frame)) break;
                        }
                        submitting = true;
                        long flushStart = Stopwatch.GetTimestamp();
                        try
                        {
                            bool reuse = mayReuse && wire.ReuseBatchLease && written == batchFrames && frame.Type == CstpFrameType.Data &&
                                frame.HadQueuedSuccessor && connection.TlsBatchFrameLimit == batchFrames;
                            retained = await wire.EndBatchAsync(true, life.Token, reuse);
                        }
                        finally { connection.RecordTlsBatchSubmit(Stopwatch.GetTimestamp() - flushStart, lastWrite); }
                    }
                    finally
                    {
                        try
                        {
                            if (!submitting) await wire.EndBatchAsync(false, CancellationToken.None);
                        }
                        finally
                        {
                            long confirmed = wire.Committed;
                            int dataBytes = 0;
                            for (int i = 0; i < written && ends[i] <= confirmed; i++) dataBytes += lengths[i];
                            if (dataBytes != 0) RecordSentData(dataBytes);
                            connection.CompleteEncryptedData(writtenData);
                        }
                    }
                    if (!retained || !wire.ReuseBatchLease || life.IsCancellationRequested ||
                        !connection.TryReadNextTlsBatch(batchFrames, out frame))
                        break;
                    wire.RecordBatchLeaseReuse();
                    mayReuse = false;
                }
            }
            finally
            {
                // 空队列、切档或关闭时不跨等待保存租约。上一批已经提交，空提交仅归还暂存。
                if (retained) await wire.EndBatchAsync(true, CancellationToken.None);
            }
        }

        ValueTask WriteFrameAsync(ReadOnlyMemory<byte> bytes, CancellationToken token)
        {
            var probe = tlsWriterTrial ? connection.WriterProbe : null;
            return probe == null ? writer.WriteAsync(bytes, token) : ObserveSslWriteAsync(bytes, probe, token);
        }

        async ValueTask ObserveSslWriteAsync(ReadOnlyMemory<byte> bytes, TlsWriterProbe probe, CancellationToken token)
        {
            var previous = probe.SetWriterPhase(TlsWriterProbe.WriterStage.SslWrite);
            long start = Stopwatch.GetTimestamp();
            try { await writer.WriteAsync(bytes, token); }
            finally
            {
                // 包含 SslStream 内部等待，以及它同步或异步触发的底层写入。
                long elapsed = Stopwatch.GetTimestamp() - start;
                probe.SetWriterPhase(previous);
                probe.RecordSslWrite(elapsed);
            }
        }

        void RecordSentData(int bytes)
        {
            connection.SentData(bytes);
            Interlocked.Exchange(ref connection.LastData, Environment.TickCount64);
        }

        async Task ProbeAsync()
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
            while (await timer.WaitForNextTickAsync(life.Token))
            {
                long now = Environment.TickCount64;
                if (now - Interlocked.Read(ref connection.LastData) > 30 * 60000L)
                {
                    connection.SetReason("idle-timeout");
                    return;
                }
                if (now - Interlocked.Read(ref connection.LastHeard) > 120000L)
                {
                    connection.SetReason("dpd-timeout");
                    return;
                }
                if (!QueueControl(CstpFrameType.DpdRequest, [])) return;
            }
        }
    }
}
