using System.Diagnostics;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Workers;

// 每条 CSTP 会话只有一个 DATA 写者。控制帧使用默认 Sample，不参与下行 DATA 统计。
internal sealed class DtlsSendTimings
{
    private readonly Lock totalsLock = new();
    private uint sequence;
    private long dataCalls, bytes, waitTicks, heldTicks, encryptTicks, drainTicks, sendTicks, pollTicks;
    private long sendCalls, pollCalls, wantWrites;
    private long outsideSendTicks, outsidePollTicks;

    internal Sample BeginData(int length)
    {
        // 每 256 次恰取一个样本，每块轮换位置，避免始终落在同一批次边界。
        uint n = sequence++;
        return (n & 255) == ((n >> 8) & 255) ? new Sample(this, length) : default;
    }

    internal struct Sample(DtlsSendTimings? owner, int bytes)
    {
        private long requested, acquired, wait, held, encrypt, drain, send, poll, outsideSend, outsidePoll;
        private int sends, polls, wants;

        internal readonly bool IsEnabled => owner != null;
        internal readonly long Now() => owner is null ? 0 : Stopwatch.GetTimestamp();
        internal void RequestGate() => requested = Now();
        internal void EnteredGate() { acquired = Now(); wait += acquired - requested; }
        internal void LeavingGate() => held += Now() - acquired;
        internal void Encrypted(long start) => encrypt += Now() - start;
        internal void Drained(long start) => drain += Now() - start;
        internal void Sent(long start, bool outsideSsl = false)
        {
            long elapsed = Now() - start;
            send += elapsed;
            if (outsideSsl) outsideSend += elapsed;
            sends++;
        }
        internal void Polled(long start, bool outsideSsl = false)
        {
            long elapsed = Now() - start;
            poll += elapsed;
            if (outsideSsl) outsidePoll += elapsed;
            polls++;
        }
        internal void WantWrite() => wants++;

        internal readonly void Complete()
        {
            if (owner is null) return;
            // 在 SSL 锁外一次发布同一样本的所有阶段，IPC 读者不会阻塞 OpenSSL。
            lock (owner.totalsLock)
            {
                owner.dataCalls++;
                owner.bytes += bytes;
                owner.waitTicks += wait;
                owner.heldTicks += held;
                owner.encryptTicks += encrypt;
                owner.drainTicks += drain;
                owner.sendTicks += send;
                owner.pollTicks += poll;
                owner.outsideSendTicks += outsideSend;
                owner.outsidePollTicks += outsidePoll;
                owner.sendCalls += sends;
                owner.pollCalls += polls;
                owner.wantWrites += wants;
            }
        }
    }

    internal DtlsTrialSendDiagnostics Snapshot()
    {
        double us = 1_000_000d / Stopwatch.Frequency;
        lock (totalsLock)
        {
            return new(dataCalls, bytes, waitTicks * us, heldTicks * us, encryptTicks * us,
                drainTicks * us, sendTicks * us, pollTicks * us, sendCalls, pollCalls, wantWrites)
            {
                SocketSendOutsideTotalUs = outsideSendTicks * us,
                SocketPollOutsideTotalUs = outsidePollTicks * us
            };
        }
    }
}
