using System.Buffers;
using System.Threading.Channels;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Session;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Models;

internal sealed class TunnelConnection(TunnelSessionInfo info, GroupInfo group, Ipv4Policy policy, string netmask,
    VpnPeerPolicy peerPolicy, VpnPeerAccess peerAccess, DaemonActivities? activities = null, TrafficMeter? traffic = null,
    ArrayPool<byte>? framePool = null, int sendQueueFrames = SendQueueOptions.DefaultFrames, SendBufferBudget? sendBufferBudget = null)
{
    internal readonly GroupInfo Group = group;
    internal readonly string Netmask = netmask;
    internal readonly int UserRevision = peerAccess.UserRevision;
    internal readonly VpnPeerPolicy PeerPolicy = peerPolicy;
    // 授权复核和双端规则判定共享注册表的状态锁。
    internal VpnPeerAccess PeerAccess = peerAccess;
    internal Task StopCallbacks = Task.CompletedTask;
    internal readonly Ipv4Policy Policy = policy;
    internal readonly TunnelSessionInfo Info = info;
    internal Workers.DtlsTrialChannel? DtlsTrial;
    internal LinkedListNode<TunnelConnection>? OnlineNode;
    internal SessionResourceAudit.SessionBuffer? ResourceAudit;
    internal readonly CancellationTokenSource Stop = new();
    internal readonly TaskCompletionSource<bool> Ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int dataCapacity = SendQueueOptions.Validate(sendQueueFrames);
    // 队列自身也按需扩容，空闲连接不预分配所有队列项。控制与 DATA 始终共用同一 FIFO。
    private Queue<OutboundFrame>? outbound = new();
    private int queuedData, recentBufferPeak;
    // 只在首帧用完后建立复用队列。每个槽可容纳协商 MTU 的完整帧，控制帧也复用已有槽。
    private Queue<byte[]>? availableBuffers;
    private byte[]? inFlightBuffer;
    private bool inFlightData;
    private int encryptedData, peakUnconfirmedData;
    // 明文归池不代表发送完成；密文仍占 DATA 额度，防止流水线暗中扩大队列。
    internal int EncryptedDataCount { get { lock (outboundGate) return encryptedData; } }
    internal int UnconfirmedDataCount { get { lock (outboundGate) return UnconfirmedData; } }
    internal int PeakUnconfirmedDataCount { get { lock (outboundGate) return peakUnconfirmedData; } }
    private int UnconfirmedData => queuedData + encryptedData + (inFlightData ? 1 : 0);
    private bool HasDataSlot => queuedData < dataCapacity && UnconfirmedData < dataCapacity + tlsBatchFrameLimit;
    private readonly int bufferSize = CstpCodec.HeaderSize + group.Mtu;
    // 信号只唤醒空队列上等待的单一 TLS 写者，积压的数据包出入队不触碰 Channel。
    private readonly Channel<bool> outboundWakeup = Channel.CreateBounded<bool>(1);
    private readonly ArrayPool<byte> buffers = framePool ?? ArrayPool<byte>.Shared;
    private readonly SendBufferBudget budget = sendBufferBudget ?? SendBufferBudget.ProcessWide;
    private readonly Lock outboundGate = new();
    private bool senderWaiting;
    private SingleTunQueueWait? tunWaitingForSlot;
    private TunReadBackpressure? tunWaitingForDrain;
    internal bool TunReadBackpressureEligible { get; set; }
    // 写者在新批次开始时读取一次。已取得租约的批次按原上限收尾。
    private volatile int tlsBatchFrameLimit = 8;
    internal int TlsBatchFrameLimit
    {
        get => tlsBatchFrameLimit;
        set => tlsBatchFrameLimit = value;
    }
    internal int OutboundCount { get { lock (outboundGate) return outbound?.Count ?? 0; } }
    internal bool NextOutboundIsData
    {
        get { lock (outboundGate) return outbound != null && outbound.TryPeek(out var next) && next.Type == CstpFrameType.Data; }
    }
    private readonly TunnelSendMetrics sendMetrics = new();
    private TlsWriterProbe? writerProbe;
    internal TlsWriterProbe? WriterProbe
    {
        get => Volatile.Read(ref writerProbe);
        set
        {
            lock (outboundGate)
            {
                if (outbound == null || ReferenceEquals(writerProbe, value)) return;
                if (writerProbe == null && value != null) TlsWriterProbe.Attached();
                bool detaching = writerProbe != null && value == null;
                Volatile.Write(ref writerProbe, value);
                if (detaching) TlsWriterProbe.Detached();
            }
        }
    }

    internal void SetSendQueueCapacity(int frames)
    {
        lock (outboundGate)
        {
            if (dataCapacity != frames) writerProbe?.CapacityChanged();
            dataCapacity = frames;
            if (writerProbe != null && outbound != null && HasDataSlot &&
                outbound.Count < dataCapacity + SendQueueOptions.ControlReserve) writerProbe.SlotAvailable();
            if (tunWaitingForSlot != null && outbound != null && HasDataSlot &&
                outbound.Count < dataCapacity + SendQueueOptions.ControlReserve) WakeTunReader();
        }
    }

    internal bool TryRentSendScratch(int size, out byte[] bytes) => budget.TryRent(buffers, size, out bytes);
    internal void ReturnSendScratch(byte[] bytes, int size) => budget.Return(buffers, bytes, size);
    internal void RecordDetachedTlsWrite(long ticks) { lock (outboundGate) sendMetrics.TlsWriteCompleted(ticks); }

    internal void RecordTlsBatchSubmit(long elapsed, long lastWrite)
    {
        lock (outboundGate) sendMetrics.BatchSubmitted(elapsed, lastWrite);
    }

    internal OutboundQueueResult QueueOutbound(CstpFrameType type, ReadOnlySpan<byte> payload,
        bool firstTunAttempt = false, SingleTunQueueWait? tunWait = null)
        => QueueOutbound(type, payload, firstTunAttempt, tunWait, null, out _);

    internal OutboundQueueResult QueueOutbound(CstpFrameType type, ReadOnlySpan<byte> payload,
        bool firstTunAttempt, SingleTunQueueWait? tunWait, TunReadBackpressure? pressure, out TunReadBackpressure? pause)
    {
        pause = null;
        if (payload.Length > Group.Mtu) return OutboundQueueResult.TooLarge;
        // DATA 不得占用最后两个控制额度。控制帧可借用尚未使用的数据额度；写者最多另持一帧。
        lock (outboundGate)
        {
            if (outbound is null) return OutboundQueueResult.Closed;
            if (firstTunAttempt) writerProbe?.ObserveTunAttempt();
            bool isData = type == CstpFrameType.Data;
            // 缩容后已有 DATA 自然排空，暂时超额的 DATA 仍给 DPD 等控制帧留出原有两个位置。
            int totalCapacity = Math.Max(dataCapacity, queuedData) + SendQueueOptions.ControlReserve;
            if (outbound.Count >= totalCapacity || (isData && !HasDataSlot))
            {
                if (firstTunAttempt)
                {
                    sendMetrics.TunQueueFirstFull();
                    writerProbe?.FirstFull(isData && queuedData == dataCapacity);
                }
                if (tunWait != null)
                {
                    if (tunWait.TryStart(System.Diagnostics.Stopwatch.GetTimestamp()))
                    {
                        tunWaitingForSlot = tunWait;
                        return OutboundQueueResult.WaitingForSlot;
                    }
                    sendMetrics.TunWaitBudgetSkipped();
                }
                sendMetrics.QueueFull(type);
                return OutboundQueueResult.Full;
            }

            byte[] bytes;
            if (availableBuffers != null && availableBuffers.TryDequeue(out var cached)) bytes = cached;
            else if (!budget.TryRent(buffers, bufferSize, out bytes))
            {
                sendMetrics.QueueBudgetRejected(type);
                return OutboundQueueResult.BudgetExceeded;
            }
            try
            {
                CstpCodec.Encode(type, payload, bytes);
                outbound.Enqueue(new(bytes, type, payload.Length, sendMetrics.SampleEnqueueTimestamp(type)));
            }
            catch
            {
                ReleaseBuffer(bytes);
                throw;
            }
            if (isData)
            {
                queuedData++;
                peakUnconfirmedData = Math.Max(peakUnconfirmedData, UnconfirmedData);
                writerProbe?.DataEnqueued(queuedData, dataCapacity);
            }
            int activeBuffers = outbound.Count + (inFlightBuffer == null ? 0 : 1);
            if (activeBuffers > recentBufferPeak) recentBufferPeak = activeBuffers;
            sendMetrics.QueueEnqueued(type, outbound.Count, queuedData);
            WakeSender(true);
            // 与写者出队共用同一个锁。高水位判断与登记通知之间不会漏掉一次排空。
            if (pressure != null && firstTunAttempt && isData && queuedData >= TunReadBackpressure.HighWatermark &&
                pressure.TryBegin())
                tunWaitingForDrain = pause = pressure;
            return OutboundQueueResult.Accepted;
        }
    }

    internal ValueTask<bool> WaitForOutboundAsync(CancellationToken token)
    {
        lock (outboundGate)
        {
            if (token.IsCancellationRequested) return ValueTask.FromCanceled<bool>(token);
            if (outbound is null) return ValueTask.FromResult(false);
            if (outbound.Count != 0) return ValueTask.FromResult(true);
            // 上次等待若先取消，投递者可能留下一个旧信号。确认队列为空后再登记本次等待，
            // 检查与登记之间没有生产者能抢先入队或关闭，唤醒不依赖超时轮询。
            outboundWakeup.Reader.TryRead(out _);
            senderWaiting = true;
            return outboundWakeup.Reader.ReadAsync(token);
        }
    }

    private void WakeSender(bool hasData)
    {
        if (!senderWaiting) return;
        senderWaiting = false;
        if (hasData) writerProbe?.WakeSignalled();
        outboundWakeup.Writer.TryWrite(hasData);
    }

    internal bool TryReadOutbound(out OutboundFrame frame)
    {
        lock (outboundGate) return TryTakeNext(out frame);
    }

    internal bool TryReadNextTlsBatch(int expectedLimit, out OutboundFrame frame)
    {
        lock (outboundGate)
        {
            frame = default;
            // 提交成功后才取下一批的首帧。单帧或队首控制帧继续走原发送路径。
            return tlsBatchFrameLimit == expectedLimit && outbound is { Count: >= 2 } &&
                TryTakeNext(out frame, dataOnly: true);
        }
    }

    // 调用方持有会话队列锁。直接衔接下一帧与空队列后首次取帧必须使用同样的深度和等待时延口径。
    private bool TryTakeNext(out OutboundFrame frame, bool dataOnly = false)
    {
        frame = default;
        if (inFlightBuffer != null || outbound == null) return false;
        // 试验批只能接续队首已就绪的 DATA。控制帧留在原 FIFO，继续由原 CSTP 写路径发送。
        if (dataOnly && (!outbound.TryPeek(out var next) || next.Type != CstpFrameType.Data)) return false;
        if (!outbound.TryDequeue(out frame)) return false;
        frame = frame with { HadQueuedSuccessor = outbound.Count > 0 };
        if (frame.Type == CstpFrameType.Data) queuedData--;
        inFlightData = frame.Type == CstpFrameType.Data;
        writerProbe?.Dequeued(HasDataSlot && outbound.Count < dataCapacity + SendQueueOptions.ControlReserve,
            frame.Type == CstpFrameType.Data, queuedData, dataCapacity);
        if (tunWaitingForSlot != null && HasDataSlot && outbound.Count < dataCapacity + SendQueueOptions.ControlReserve)
            WakeTunReader();
        if (tunWaitingForDrain != null && queuedData <= TunReadBackpressure.LowWatermark)
        {
            tunWaitingForDrain.Drained();
            tunWaitingForDrain = null;
        }
        sendMetrics.QueueDequeued(frame);
        inFlightBuffer = frame.Buffer;
        return true;
    }

    private void WakeTunReader()
    {
        tunWaitingForSlot?.Notify();
        tunWaitingForSlot = null;
    }

    internal void CancelTunReadBackpressure()
    {
        lock (outboundGate) CancelTunDrainWait();
    }

    private void CancelTunDrainWait()
    {
        tunWaitingForDrain?.Cancel();
        tunWaitingForDrain = null;
    }

    internal void CompleteTunQueueWait(bool recovered, bool expired, bool aborted, long elapsedTicks)
    {
        lock (outboundGate)
        {
            tunWaitingForSlot = null;
            if (aborted) sendMetrics.TunWaitAborted();
            sendMetrics.TunWaitCompleted(recovered, expired, elapsedTicks);
        }
    }

    internal void ReturnOutbound(OutboundFrame frame, long tlsWriteTicks = -1) =>
        FinishOutbound(frame, tlsWriteTicks, false, default, out _);

    internal void ReturnOutboundEncrypted(OutboundFrame frame, long tlsWriteTicks) =>
        FinishOutbound(frame, tlsWriteTicks, false, default, out _, retainData: true);

    internal bool ReturnOutboundEncryptedAndTryReadNext(OutboundFrame frame, long ticks, CancellationToken token,
        out OutboundFrame next, bool dataOnly = false) =>
        FinishOutbound(frame, ticks, true, token, out next, dataOnly, retainData: true);

    internal void CompleteEncryptedData(int count)
    {
        lock (outboundGate)
        {
            if (count < 0 || count > encryptedData) throw new InvalidOperationException("Invalid encrypted DATA credit.");
            encryptedData -= count;
            if (outbound != null && HasDataSlot && outbound.Count < dataCapacity + SendQueueOptions.ControlReserve)
            {
                writerProbe?.SlotAvailable();
                WakeTunReader();
            }
        }
    }

    internal bool ReturnOutboundAndTryReadNext(OutboundFrame frame, long tlsWriteTicks, CancellationToken token,
        out OutboundFrame next) => FinishOutbound(frame, tlsWriteTicks, true, token, out next);

    internal bool ReturnOutboundAndTryReadNextData(OutboundFrame frame, CancellationToken token, out OutboundFrame next) =>
        FinishOutbound(frame, -1, true, token, out next, dataOnly: true);

    private bool FinishOutbound(OutboundFrame frame, long tlsWriteTicks, bool takeNext, CancellationToken token,
        out OutboundFrame next, bool dataOnly = false, bool retainData = false)
    {
        // 只有唯一写者会归还在途槽。关闭者不会动它，生产者在它进入复用队列前也拿不到它。
        // 写结束后在锁外擦除，再把归还和下一次出队合成一次加锁。
        if (frame.Buffer == null || !ReferenceEquals(inFlightBuffer, frame.Buffer))
            throw new InvalidOperationException("Frame is not owned by the TLS writer.");
        frame.Clear();
        next = default;
        lock (outboundGate)
        {
            inFlightBuffer = null;
            inFlightData = false;
            if (retainData && frame.Type == CstpFrameType.Data) encryptedData++;
            if (tlsWriteTicks >= 0) sendMetrics.TlsWriteCompleted(tlsWriteTicks);
            if (outbound != null)
            {
                (availableBuffers ??= new()).Enqueue(frame.Buffer);
                return takeNext && !token.IsCancellationRequested && TryTakeNext(out next, dataOnly);
            }
        }
        // 正在发送时队列已关闭，写操作结束后直接归还给底层池。
        ReleaseBuffer(frame.Buffer);
        return false;
    }

    private void ReleaseBuffer(byte[] bytes) => budget.Return(buffers, bytes, bufferSize);

    // 每次维护只看本周期的最高同时需求。突发结束后留下近期真正用过的槽，
    // 完全空闲则归还全部。清零和底层池调用在会话锁、注册表锁以外执行。
    internal void TrimIdleSendBuffers()
    {
        Queue<byte[]> release;
        lock (outboundGate)
        {
            if (outbound == null) return;
            int active = outbound.Count + (inFlightBuffer == null ? 0 : 1);
            int keep = Math.Max(0, recentBufferPeak - active);
            recentBufferPeak = active;
            if (availableBuffers == null || availableBuffers.Count <= keep) return;
            if (keep == 0)
            {
                release = availableBuffers;
                availableBuffers = null;
            }
            else
            {
                release = new(availableBuffers.Count - keep);
                while (availableBuffers.Count > keep) release.Enqueue(availableBuffers.Dequeue());
            }
        }
        while (release.TryDequeue(out var bytes)) ReleaseBuffer(bytes);
    }

    internal void CloseOutbound()
    {
        Queue<OutboundFrame> queued;
        Queue<byte[]>? available;
        lock (outboundGate)
        {
            if (outbound is null) return;
            queued = outbound;
            available = availableBuffers;
            outbound = null;
            availableBuffers = null;
            queuedData = 0;
            if (writerProbe != null)
            {
                Volatile.Write(ref writerProbe, null);
                TlsWriterProbe.Detached();
            }
            WakeTunReader();
            CancelTunDrainWait();
            WakeSender(false);
            outboundWakeup.Writer.TryComplete();
        }
        // 摘下的队列只归关闭者。批量擦除在注册表锁和会话锁外进行，在途帧由写者归还。
        while (queued.TryDequeue(out var frame)) ReleaseBuffer(frame.Buffer);
        if (available != null)
            while (available.TryDequeue(out var bytes)) ReleaseBuffer(bytes);
    }

    internal int Finishing;
    internal long Received, Sent, Dropped;
    internal void ReceivedData(int length)
    {
        Interlocked.Add(ref Received, length);
        traffic?.Record(Info.UserId, length, 0);
    }
    internal void SentData(int length)
    {
        Interlocked.Add(ref Sent, length);
        traffic?.Record(Info.UserId, 0, length);
    }
    internal long LastHeard = Environment.TickCount64, LastData = Environment.TickCount64;
    internal readonly TunnelLifetime Lifetime = new();
    private string? reason;
    internal string Reason => Volatile.Read(ref reason) ?? "client-disconnected";
    internal void SetReason(string value) => Interlocked.CompareExchange(ref reason, value, null);
    internal void Drop(string reason)
    {
        Interlocked.Increment(ref Dropped);
        activities?.Repeated("vpn-tun", "tun.packet.dropped", 4, reason);
    }
    internal void RejectFrame(string reason)
    {
        Interlocked.Increment(ref Dropped);
        SetReason("invalid-cstp-frame");
        activities?.Repeated("vpn-protocol", "protocol.rejected", 4, reason);
    }
    internal void DeviceWriteFailed()
    {
        SetReason("tun-write-failed");
        activities?.Repeated("vpn-tun", "tun.write.failed", 3, "device-io");
    }
    internal TunnelSessionInfo Snapshot()
    {
        lock (outboundGate) return Info with
        {
            BytesReceived = Interlocked.Read(ref Received),
            BytesSent = Interlocked.Read(ref Sent),
            DtlsTrial = Volatile.Read(ref DtlsTrial)?.Snapshot(),
            SendDiagnostics = sendMetrics.Snapshot(outbound?.Count ?? 0, queuedData, dataCapacity) with
            {
                ProcessBufferBytes = budget.UsedBytes,
                ProcessBufferLimitBytes = budget.LimitBytes
            }
        };
    }
}
