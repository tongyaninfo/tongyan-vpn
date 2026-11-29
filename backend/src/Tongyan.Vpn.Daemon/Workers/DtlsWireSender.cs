using System.Net.Sockets;
using System.Diagnostics;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Workers;

// SSL 调用者按生成顺序持有 Order；一次原子 UDP 发送及其一次重试都在同一份密文租约内完成。
internal sealed class DtlsWireSender(DtlsWireSender.SendCall send, Func<int, SelectMode, bool> poll,
    DtlsWireSender.SendManyCall? sendMany = null)
{
    internal delegate int SendCall(ReadOnlySpan<byte> data, SocketFlags flags, out SocketError error);
    internal delegate int SendManyCall(ReadOnlySpan<byte> slots, int stride, ReadOnlySpan<int> sizes, out SocketError error);
    internal readonly Lock Order = new();
    private long pressureEvents;
    private int lastError, lastErrorBytes;
    // 只在 Order 内读写。致命错误在交还次序前公布，后继控制记录无法越过该错误。
    internal string? Failure { get; private set; }
    internal long PressureEvents => Interlocked.Read(ref pressureEvents);
    internal int LastError => Volatile.Read(ref lastError);
    internal int LastErrorBytes => Volatile.Read(ref lastErrorBytes);
    private volatile bool unavailable;
    internal bool NativeBatchAvailable => sendMany != null && !unavailable;
    private long pairs, triples, fours, nativeCalls, nativePackets, partialCalls, singleAttempts, unsupportedCalls;
    private long sampleCalls, samplePackets, sampleTicks;
    private long callsInsideSsl, sampleTicksInsideSsl;

    // 唯一 DATA 写者在 Order 内提交，快照只读计数，避免运维 IPC 在 UDP 系统调用期间阻塞。
    internal DtlsBatchSendDiagnostics BatchSnapshot() => new(Volatile.Read(ref pairs), Volatile.Read(ref triples),
        Volatile.Read(ref fours), Volatile.Read(ref nativeCalls), Volatile.Read(ref nativePackets),
        Volatile.Read(ref partialCalls), Volatile.Read(ref singleAttempts), Volatile.Read(ref unsupportedCalls),
        Volatile.Read(ref sampleCalls), Volatile.Read(ref samplePackets),
        Volatile.Read(ref sampleTicks) * (1_000_000d / Stopwatch.Frequency))
    {
        NativeCallsInsideSsl = Volatile.Read(ref callsInsideSsl),
        SampledNativeInsideTotalUs = Volatile.Read(ref sampleTicksInsideSsl) * (1_000_000d / Stopwatch.Frequency)
    };

    internal void SendBatch(byte[] slots, int stride, ReadOnlySpan<int> sizes, Span<DtlsSendResult> results,
        bool outsideSsl = true)
    {
        LinuxDtlsBatchSocket.ValidateSlots(slots, stride, sizes);
        if (results.Length != sizes.Length) throw new ArgumentException("Datagram result count differs.", nameof(results));
        results.Fill(DtlsSendResult.UseTls);
        switch (sizes.Length) { case 2: pairs++; break; case 3: triples++; break; case 4: fours++; break; }
        int index = 0;
        bool retry = false;
        while (index < sizes.Length && Failure is null)
        {
            var remaining = sizes[index..];
            var bytes = slots.AsSpan(index * stride);
            if (remaining.Length == 1 || unavailable || sendMany is null)
            {
                DtlsSendTimings.Sample noSample = default;
                singleAttempts++;
                results[index++] = Send(bytes[..remaining[0]], ref noSample, outsideSsl: true);
                continue;
            }

            if (!outsideSsl) callsInsideSsl++;
            long sequence = nativeCalls++;
            long start = (sequence & 255) == ((sequence >> 8) & 255) ? Stopwatch.GetTimestamp() : 0;
            int sent;
            SocketError error;
            try { sent = sendMany(bytes, stride, remaining, out error); }
            catch (SocketException ex) { sent = -1; error = ex.SocketErrorCode; }
            if (start != 0)
            {
                long elapsed = Stopwatch.GetTimestamp() - start;
                sampleTicks += elapsed;
                if (!outsideSsl) sampleTicksInsideSsl += elapsed;
                samplePackets += Math.Clamp(sent, 0, remaining.Length);
                sampleCalls++;
            }
            if (sent > remaining.Length) throw new IOException("Invalid UDP submission count.");
            if (sent > 0)
            {
                // Linux 正返回值只确认这个前缀。后面的报文仍保留原密文与明文。
                results.Slice(index, sent).Fill(DtlsSendResult.Sent);
                nativePackets += sent;
                if (sent < remaining.Length) partialCalls++;
                index += sent;
                retry = false;
                continue;
            }
            if (error == SocketError.OperationNotSupported)
            {
                unavailable = true;
                unsupportedCalls++;
                continue;
            }
            Volatile.Write(ref lastError, (int)error);
            Volatile.Write(ref lastErrorBytes, remaining[0]);
            if (!DtlsTrialChannel.IsSendPressure(error))
            {
                Failure = error == SocketError.MessageSize ? "socket-message-size" : "socket-send-failed";
                break;
            }
            if (!retry)
            {
                Interlocked.Increment(ref pressureEvents);
                try { retry = poll(1000, SelectMode.SelectWrite); }
                catch (SocketException ex)
                {
                    Volatile.Write(ref lastError, (int)ex.SocketErrorCode);
                    Failure = "socket-poll-failed";
                    break;
                }
                if (retry) continue;
            }
            // 持续拥塞只处理队首这一报，其余未提交报各自保有独立重试机会。
            results[index++] = DtlsSendResult.Dropped;
            retry = false;
        }
    }

    internal DtlsSendResult Send(ReadOnlySpan<byte> data, ref DtlsSendTimings.Sample sample, bool outsideSsl)
    {
        if (Failure != null) return DtlsSendResult.UseTls;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            long before = sample.Now();
            int sent;
            SocketError error;
            try { sent = send(data, SocketFlags.None, out error); }
            catch (SocketException e) { sent = 0; error = e.SocketErrorCode; }
            finally { sample.Sent(before, outsideSsl); }
            if (error == SocketError.Success && sent == data.Length) return DtlsSendResult.Sent;
            Volatile.Write(ref lastError, (int)error);
            Volatile.Write(ref lastErrorBytes, data.Length);
            if (!DtlsTrialChannel.IsSendPressure(error) || sent > 0)
            {
                Failure = error == SocketError.MessageSize ? "socket-message-size" : "socket-send-failed";
                return DtlsSendResult.UseTls;
            }
            if (attempt != 0) break;
            Interlocked.Increment(ref pressureEvents);
            before = sample.Now();
            try { if (!poll(1000, SelectMode.SelectWrite)) break; }
            catch (SocketException e)
            {
                Volatile.Write(ref lastError, (int)e.SocketErrorCode);
                Failure = "socket-poll-failed";
                return DtlsSendResult.UseTls;
            }
            finally { sample.Polled(before, outsideSsl); }
        }
        return DtlsSendResult.Dropped;
    }
}
