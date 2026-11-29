using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 每个连接有独立的分钟桶。数据包线程只接触本会话的内存，SQLite 由单一写入者访问。
internal sealed class SessionResourceAudit
{
    private readonly TimeProvider clock;
    private readonly Action<SessionAuditBatch> write;
    private readonly Action<string> report;
    private readonly int keysPerSession;
    private readonly int maxBufferedKeys;
    private int bufferedKeys;
    private readonly ConcurrentDictionary<SessionBuffer, byte> sessions = new();
    private readonly SemaphoreSlim writer = new(1);
    // 由单写入者维护恢复边沿，多个会话连续失败只在首次成功写入时报告一次恢复。
    private bool writeFailed;
    private long failures, droppedPackets, finalFlushFailures, lastSuccessUtcTicks;

    internal SessionResourceAudit(TimeProvider clock, Action<SessionAuditBatch> write,
        Action<string> report, int keysPerSession = 512, int maxBufferedKeys = 131072) =>
        (this.clock, this.write, this.report, this.keysPerSession, this.maxBufferedKeys) = (clock, write, report, keysPerSession, maxBufferedKeys);

    private bool TryReserveKey()
    {
        if (Interlocked.Increment(ref bufferedKeys) <= maxBufferedKeys) return true;
        Interlocked.Decrement(ref bufferedKeys);
        return false;
    }

    internal sealed class SessionBuffer
    {
        private sealed class Count(DateTimeOffset at)
        {
            internal DateTimeOffset First = at, Last = at;
            internal long Packets, Bytes;
        }

        private readonly SessionResourceAudit owner;
        private readonly string sessionId;
        private readonly object gate = new();
        private Dictionary<(long Minute, uint Target), Count> rows = new();
        private bool gap, gapSaved, closing, sealedBatch;
        private int reservedKeys;
        // 单个会话始终只有一个未确认批次，重试不递增序号，SQLite 只需保存最后一个确认序号。
        private long sequence;
        internal SessionAuditBatch? Pending;

        internal SessionBuffer(SessionResourceAudit owner, string sessionId) =>
            (this.owner, this.sessionId) = (owner, sessionId);

        // 有效上行 IPv4 包成功写入 TUN 或进入在线对端发送队列后计入目标访问。
        internal void Record(ReadOnlySpan<byte> packet)
        {
            uint target = BinaryPrimitives.ReadUInt32BigEndian(packet[16..]);
            var at = owner.clock.GetUtcNow();
            var key = (at.UtcTicks - at.UtcTicks % TimeSpan.TicksPerMinute, target);
            bool firstLoss = false;
            lock (gate)
            {
                if (closing) return;
                if (!rows.TryGetValue(key, out var count))
                {
                    if (rows.Count < owner.keysPerSession && owner.TryReserveKey())
                    {
                        count = new Count(at);
                        rows.Add(key, count);
                        reservedKeys++;
                    }
                    else
                    {
                        firstLoss = !gap;
                        gap = true;
                        Interlocked.Increment(ref owner.droppedPackets);
                    }
                }
                if (count != null)
                {
                    if (at < count.First) count.First = at;
                    if (at > count.Last) count.Last = at;
                    count.Packets++;
                    count.Bytes += packet.Length;
                }
            }
            if (firstLoss) owner.report("capacity");
        }

        internal (bool Complete, bool NeedsFlush) BeginClose()
        {
            lock (gate)
            {
                closing = true;
                return (!gap, PendingCountUnderLock() > 0);
            }
        }

        internal bool IsClosing { get { lock (gate) return closing; } }

        internal int PendingCount
        {
            get { lock (gate) return PendingCountUnderLock(); }
        }

        private int PendingCountUnderLock() => (rows.Count > 0 || gap && !gapSaved && !sealedBatch ? 1 : 0) + (sealedBatch ? 1 : 0);

        internal SessionAuditBatch? Seal()
        {
            Dictionary<(long Minute, uint Target), Count> sealedRows;
            bool saveGap;
            lock (gate)
            {
                saveGap = gap && !gapSaved;
                if (rows.Count == 0 && !saveGap) return null;
                sealedBatch = true;
                sealedRows = rows;
                rows = new();
            }
            var slices = new SessionResourceSlice[sealedRows.Count];
            Span<byte> address = stackalloc byte[4];
            int index = 0;
            foreach (var (key, count) in sealedRows)
            {
                BinaryPrimitives.WriteUInt32BigEndian(address, key.Target);
                slices[index++] = new(sessionId, new DateTimeOffset(key.Minute, TimeSpan.Zero),
                    new IPAddress(address).ToString(), count.First, count.Last, count.Packets, count.Bytes);
            }
            return new(sessionId, ++sequence, slices, saveGap);
        }

        internal void Saved(SessionAuditBatch batch)
        {
            lock (gate)
            {
                if (batch.HasGap) gapSaved = true;
                sealedBatch = false;
                Pending = null;
                // 收尾等待超时可能已退还整个会话的容量，迟到的提交回执不能再退还一次。
                int released = Math.Min(reservedKeys, batch.Resources.Count);
                reservedKeys -= released;
                Interlocked.Add(ref owner.bufferedKeys, -released);
            }
        }

        internal void ReleaseRemaining()
        {
            bool discarded;
            lock (gate)
            {
                discarded = rows.Count != 0;
                rows.Clear();
                Interlocked.Add(ref owner.bufferedKeys, -reservedKeys);
                reservedKeys = 0;
            }
            // 活跃桶还没交给 SQLite，可以确认丢弃；在途或提交回执未知的批次另作记录。
            if (discarded) owner.report("buffer-discarded");
        }
    }

    internal SessionBuffer Start(string sessionId)
    {
        var session = new SessionBuffer(this, sessionId);
        sessions.TryAdd(session, 0);
        return session;
    }

    internal SessionAuditPersistenceStatus Status()
    {
        long ticks = Interlocked.Read(ref lastSuccessUtcTicks);
        return new(sessions.Keys.Sum(s => s.PendingCount), Interlocked.Read(ref failures),
            Interlocked.Read(ref droppedPackets), ticks == 0 ? null : new(ticks, TimeSpan.Zero),
            Interlocked.Read(ref finalFlushFailures));
    }

    internal async Task RunAsync(CancellationToken stop)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        while (await timer.WaitForNextTickAsync(stop)) await CheckpointAsync(stop);
    }

    internal async Task CheckpointAsync(CancellationToken stop)
    {
        foreach (var session in sessions.Keys)
        {
            await writer.WaitAsync(stop);
            try
            {
                if (!session.IsClosing) Flush(session);
            }
            finally { writer.Release(); }
        }
    }

    internal async Task<bool> FinishAsync(SessionBuffer session)
    {
        var (complete, needsFlush) = session.BeginClose();
        try
        {
            // 没有待确认的数据时只需要 EndTunnel 提交状态，无需等待其他会话的慢写入。
            if (!needsFlush) return complete;
            // 关闭单个会话时限时等待已在写入的批次。磁盘长期不可用时允许释放租约并记录缺口。
            if (!await writer.WaitAsync(TimeSpan.FromSeconds(6)))
            {
                Interlocked.Increment(ref finalFlushFailures);
                report("final-flush-timeout");
                return false;
            }
            try
            {
                // 最多一个待确认批次和一个活跃缓冲。SQLite 提交结果不明确时幂等重试一次。
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    if (await Task.Run(() => Flush(session))) return complete;
                    if (attempt == 0) await Task.Delay(100);
                }
                // 写入异常也可能发生在提交之后，单独计入未确认会话，不推测其丢包数量。
                Interlocked.Increment(ref finalFlushFailures);
                report("final-write-unconfirmed");
                return false;
            }
            finally { writer.Release(); }
        }
        finally
        {
            session.ReleaseRemaining();
            sessions.TryRemove(session, out _);
        }
    }

    private bool Flush(SessionBuffer session)
    {
        // 进入这里已持有全局写入信号量，慢写和重试都不占用数据包线程的锁。
        if (session.Pending != null && !Persist(session, session.Pending)) return false;
        var next = session.Seal();
        if (next == null) return true;
        session.Pending = next;
        return Persist(session, next);
    }

    private bool Persist(SessionBuffer session, SessionAuditBatch batch)
    {
        try { write(batch); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Interlocked.Increment(ref failures);
            writeFailed = true;
            report("write-failed");
            return false;
        }
        Interlocked.Exchange(ref lastSuccessUtcTicks, clock.GetUtcNow().UtcTicks);
        session.Saved(batch);
        if (writeFailed)
        {
            writeFailed = false;
            report("write-recovered");
        }
        return true;
    }
}
