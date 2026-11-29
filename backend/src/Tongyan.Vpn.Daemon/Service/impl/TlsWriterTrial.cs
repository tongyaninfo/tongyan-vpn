using System.Net.Sockets;
using System.Text.Json;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Options;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 仅由已启用现场对照的 Daemon 构造。在已认证、唯一在线且具备密文批写观测条件的 TLS 会话上切档。
internal sealed class TlsWriterTrial
{
    private readonly Lock gate = new();
    private readonly Dictionary<TunnelConnection, (Socket? Socket, TlsRecordBatchStream? Wire)> online = [];
    private TunnelConnection? owner;
    private TunnelConnection? extendedBatchOwner;
    private TlsRecordBatchStream? reuseWire;
    private int? requestedFrames;
    private bool? requestedReuse;
    private Socket? activeSocket;
    private bool originalNoDelay;
    private int requested, applied;
    internal static int ReadMode() => ControlledTrialFile.Read(
        ControlledTrialFile.DirectoryPath + "/tls-writer-mode", DtlsReceiveTrial.ReadMode, 0);

    internal static int? ReadBatchFrames() => ControlledTrialFile.Read<int?>(
        ControlledTrialFile.DirectoryPath + "/tls-batch-frames", ReadBatchFrames, null);

    internal static bool? ReadBatchReuse() => ControlledTrialFile.Read<bool?>(
        ControlledTrialFile.DirectoryPath + "/tls-batch-reuse", ControlledTrialFile.ReadSwitch, null);

    internal static int? ReadBatchFrames(Stream stream)
    {
        // 最长有效内容是 16 加 CRLF；多读一字节以拒绝附带其他内容的前缀。
        Span<byte> bytes = stackalloc byte[5];
        var value = bytes[..stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false)];
        if (value.EndsWith("\r\n"u8)) value = value[..^2];
        else if (value.EndsWith("\n"u8)) value = value[..^1];
        if (value.SequenceEqual("16"u8)) return 16;
        return value.SequenceEqual("8"u8) ? 8 : null;
    }

    internal void Connected(TunnelConnection connection, Socket? socket, TlsRecordBatchStream? wire = null)
    {
        lock (gate)
        {
            online.Add(connection, (socket, wire));
            Apply();
        }
    }

    internal void Disconnected(TunnelConnection connection)
    {
        lock (gate)
        {
            online.Remove(connection);
            // 此连接即将关闭，即使系统已关闭套接字，也要解除探针及其 TUN 批次采样。
            if (ReferenceEquals(connection, owner)) Release(closing: true);
            Apply();
        }
    }

    internal void Refresh(int mode, int? batchFrames = null, bool? reuse = null)
    {
        lock (gate)
        {
            requested = mode is 1 or 2 ? mode : 0;
            requestedFrames = batchFrames is 8 or 16 ? batchFrames : null;
            requestedReuse = reuse;
            Apply();
            if ((requestedFrames.HasValue || requestedReuse.HasValue) && online.Count == 1)
            {
                var entry = online.First();
                if (entry.Value.Wire is { } wire && entry.Value.Socket != null)
                {
                    var row = new { atUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), requestedFrames,
                        appliedFrames = entry.Key.TlsBatchFrameLimit, transportWrites = wire.TransportWrites,
                        committedBytes = wire.Committed, requestedReuse, appliedReuse = wire.ReuseBatchLease,
                        reusedBatchLeases = wire.ReusedBatchLeases };
                    Console.WriteLine("TLS batch trial sample " + JsonSerializer.Serialize(row));
                }
            }
            if (applied == 0 || owner?.WriterProbe is not { } probe || activeSocket == null) return;
            try
            {
                // 每个维护周期输出一次累计量；日志不包含账号、地址或报文。
                var row = new { atUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), mode = applied,
                    originalNoDelay, noDelay = activeSocket.NoDelay, timings = probe.Snapshot() };
                Console.WriteLine("TLS writer sample " + JsonSerializer.Serialize(row));
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
        }
    }

    private void Apply()
    {
        // 仅在一条合格 TLS 会话且写者探针关闭时改变下一批的额度。第二条会话上线同步撤销。
        var candidate = online.Count == 1 ? online.First() : default;
        bool eligible = candidate.Value is { Socket: not null, Wire: not null };
        var next = eligible && requested == 0 && requestedFrames == 16 ? candidate.Key : null;
        // 只在单会话试验档传递同一份密文缓冲。资格撤销时下一个批边界恢复逐批归还。
        var nextWire = eligible && requestedReuse == true ? candidate.Value.Wire : null;
        if (!ReferenceEquals(reuseWire, nextWire))
        {
            if (reuseWire != null) reuseWire.ReuseBatchLease = false;
            if (nextWire != null) nextWire.ReuseBatchLease = true;
            reuseWire = nextWire;
        }
        if (!ReferenceEquals(extendedBatchOwner, next))
        {
            if (extendedBatchOwner != null) extendedBatchOwner.TlsBatchFrameLimit = 8;
            if (next != null) next.TlsBatchFrameLimit = 16;
            extendedBatchOwner = next;
        }
        if (requested == 0 || online.Count != 1)
        {
            Release(closing: false);
            return;
        }
        var entry = online.First();
        if (entry.Value.Socket is not { } socket) return;
        try
        {
            if (owner == null)
            {
                originalNoDelay = socket.NoDelay;
                activeSocket = socket;
                owner = entry.Key;
            }
            bool desired = requested == 2 || originalNoDelay;
            if (socket.NoDelay != desired) socket.NoDelay = desired;
            if (applied == requested) return;
            if (socket.NoDelay != desired) return;
            owner.WriterProbe ??= new TlsWriterProbe();
            applied = requested;
            Console.WriteLine($"TLS writer trial applied: mode={applied}, noDelay={desired}.");
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            // 读回失败不确认切档，下一维护周期重新核实。
            applied = 0;
        }
    }

    private void Release(bool closing)
    {
        if (owner == null || activeSocket == null) return;
        owner.WriterProbe = null;
        try
        {
            if (activeSocket.NoDelay != originalNoDelay) activeSocket.NoDelay = originalNoDelay;
            if (activeSocket.NoDelay != originalNoDelay && !closing) { applied = 0; return; }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            if (!closing) { applied = 0; return; }
        }
        owner = null;
        activeSocket = null;
        applied = 0;
        Console.WriteLine("TLS writer trial inactive.");
    }
}
