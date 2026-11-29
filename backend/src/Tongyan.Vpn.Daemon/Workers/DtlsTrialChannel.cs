using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Service;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Workers;

// 试验仅接纳已通过 CSTP 认证、来源与管理员指定 IPv4 相同的一条连接。TCP 始终保留。
internal sealed class DtlsTrialChannel : IDtlsTrialBatchDataPath, IAsyncDisposable
{
    internal const string SourceVariable = "TONGYAN_VPN_DTLS_TRIAL_SOURCE";
    internal const string DeadlinePath = "/run/tongyan-vpn-perf/dtls-trial-until";
    private const int BufferSize = OpenSslDtlsPeer.MaxDatagramSize;
    private readonly Lock gate = new();
    private readonly DtlsReceiveTimings receiveTimings = new();
    private readonly DtlsSendTimings sendTimings = new();
    private readonly DtlsSendTimings batchPreparationTimings = new();
    private const int BatchWireBytes = BufferSize * CstpDtlsBatch.MaxPackets;
    private byte[]? batchWire;
    private readonly Socket socket;
    private readonly DtlsReceiveTrial receiveTrial;
    private DtlsReceiveMode receiveMode => receiveTrial.Snapshot().Mode;
    private readonly OpenSslDtlsPeer peer;
    private readonly IPAddress source;
    private readonly SecurityAdmission? security;
    private readonly string sourceIp;
    private readonly byte[] sessionId;
    private readonly byte[] wire = new byte[BufferSize];
    // 只有 CSTP 下行循环可写，控制记录继续使用 wire，锁外提交期间不会覆盖 DATA 密文。
    private readonly byte[] dataWire = new byte[BufferSize];
    private readonly DtlsWireSender wireSender;
    private readonly byte[] send = new byte[BufferSize];
    private readonly TunnelConnection connection;
    private readonly TunnelRegistry registry;
    private readonly ITunnelDevice device;
    private readonly CancellationTokenSource stop;
    private readonly long deadline;
    private Task worker = Task.CompletedTask;
    private volatile bool active;
    private volatile int hotPathMode;
    private bool hotPathEnabled => hotPathMode != 0;
    private bool matched;
    private bool failed;
    private long lastUdp, lastProbe, handshakeStart;
    private long receivedBytes, sentBytes, receivedPackets, sentPackets;
    private long mssClampedSynPackets;
    private long pressureDrops;
    private DtlsDatagramReceiver? queuedReceiver;
    private DtlsForwardQueue? forwardQueue;
    // 只有解密生产者设置，回到内联时先等上一个已提交的序号。
    private bool queuedForwarding;
    private long invalidWireDatagrams;
    private int receiveGeneration;
    private string state = "waiting-client-hello";
    internal string Headers { get; }

    internal DtlsTrialChannel(Socket socket, OpenSslDtlsPeer peer, IPAddress source, byte[] sessionId,
        TunnelConnection connection, TunnelRegistry registry, ITunnelDevice device, long deadline, CancellationToken host,
        int port, bool hotPath, DtlsWireSender wireSender)
        : this(socket, peer, source, sessionId, connection, registry, device, deadline, host, port,
            hotPath ? 1 : 0, wireSender) { }

    internal DtlsTrialChannel(Socket socket, OpenSslDtlsPeer peer, IPAddress source, byte[] sessionId,
        TunnelConnection connection, TunnelRegistry registry, ITunnelDevice device, long deadline, CancellationToken host,
        int port, int hotPath, DtlsWireSender wireSender, SecurityAdmission? security = null)
    {
        this.socket = socket;
        this.wireSender = wireSender;
        receiveTrial = new(socket);
        receiveTrial.TryPromote(DtlsReceiveTrial.ReadMode());
        hotPathMode = hotPath;
        this.peer = peer;
        this.source = source;
        this.security = security;
        sourceIp = SecurityIpAddress.Normalize(source);
        this.sessionId = sessionId;
        this.connection = connection;
        this.registry = registry;
        this.device = device;
        this.deadline = deadline;
        stop = CancellationTokenSource.CreateLinkedTokenSource(host, connection.Stop.Token);
        Headers = Dtls12Offer.ResponseHeaders(sessionId, port, connection.Group.Mtu);
    }

    internal static long ReadDeadline()
    {
        try
        {
            using var f = File.OpenRead(DeadlinePath);
            Span<byte> buf = stackalloc byte[16];
            var value = buf[..f.ReadAtLeast(buf, buf.Length, throwOnEndOfStream: false)].TrimEnd((byte)'\n');
            return value.Length <= 12 && long.TryParse(value, NumberStyles.None,
                CultureInfo.InvariantCulture, out long t) ? t : 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return 0; }
    }

    internal static DtlsTrialChannel? TryOpen(string remote, int port, TunnelHttpRequest request,
        TunnelConnection connection, TunnelRegistry registry, ITunnelDevice device, CancellationToken host,
        SecurityAdmission? security = null)
    {
        if (!OperatingSystem.IsLinux() || !IPAddress.TryParse(Environment.GetEnvironmentVariable(SourceVariable), out var allowed)
            || !IPAddress.TryParse(remote, out var ip) || !allowed.Equals(ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            return null;
        if (security?.IsBlocked(remote) == true) return null;
        long deadline = ReadDeadline();
        long remaining = deadline - DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (remaining is <= 0 or > 3600 || connection.Group.Mtu + 38 > 1472) return null;
        bool masterPresent = request.HasValidDtlsMasterSecret;
        using var offer = request.TakeDtls12Offer();
        if (offer is null)
        {
            // 只报告白名单能力与材料形状，不输出未经校验的请求头值、密钥或会话标识。
            Console.WriteLine($"DTLS trial: offer-unavailable h12={request.Headers.ContainsKey("X-DTLS12-CipherSuite")} legacy={request.Headers.ContainsKey("X-DTLS-CipherSuite")} master48={masterPresent}.");
            return null;
        }
        var id = RandomNumberGenerator.GetBytes(32);
        var peer = OpenSslDtlsPeer.TryCreate(id, offer.MasterSecret, 1472);
        if (peer is null) { Console.WriteLine("DTLS trial: native-unavailable."); return null; }
        Socket? s = null;
        try
        {
            s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.Blocking = false;
            s.DontFragment = true;
            s.Bind(new IPEndPoint(IPAddress.Any, port));
            return new(s, peer, ip, id, connection, registry, device, deadline, host,
                ((IPEndPoint)s.LocalEndPoint!).Port, DtlsReceiveTrial.ReadHotPath(),
                new(s.Send, s.Poll, LinuxDtlsBatchSocket.Create(s)), security);
        }
        catch (SocketException) { s?.Dispose(); peer.Dispose(); Console.WriteLine("DTLS trial: socket-unavailable."); return null; }
        catch { s?.Dispose(); peer.Dispose(); throw; }
    }

    internal void Start() => worker = RunAsync();
    internal DtlsTrialDiagnostics Snapshot()
    {
        int error = wireSender.LastError, length = wireSender.LastErrorBytes;
        var settings = receiveTrial.Snapshot();
        var reader = Volatile.Read(ref queuedReceiver);
        return new(Volatile.Read(ref state), Interlocked.Read(ref receivedPackets), Interlocked.Read(ref sentPackets),
            Interlocked.Read(ref receivedBytes), Interlocked.Read(ref sentBytes))
        {
            SendPressureEvents = wireSender.PressureEvents,
            SendPressureDrops = Interlocked.Read(ref pressureDrops),
            LastSocketError = error == 0 ? null : error,
            LastErrorDatagramBytes = length == 0 ? null : length,
            Send = sendTimings.Snapshot(),
            BatchPreparation = batchPreparationTimings.Snapshot(),
            HotPathMode = hotPathMode,
            BatchSend = wireSender.BatchSnapshot(),
            NegotiatedMtu = connection.Group.Mtu,
            MssClampedSynPackets = Interlocked.Read(ref mssClampedSynPackets),
            Receive = receiveTimings.Snapshot((int)settings.Mode, settings.RequestedBufferBytes,
                settings.EffectiveBufferBytes, reader != null && active, reader?.PeakSlots ?? 0,
                reader?.FullDrops ?? 0, Interlocked.Read(ref invalidWireDatagrams))
                with { ForwardQueue = Volatile.Read(ref forwardQueue)?.Snapshot() }
        };
    }

    // 只看公开握手元数据，先匹配源和已由 TLS 分配的会话 ID；业务转发另需验证 Finished 与记录认证。
    internal static bool MatchesClientHello(ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> id)
    {
        if (id.Length != 32 || datagram.Length < 92 || datagram[0] != 22 || datagram[1] != 0xfe
            || datagram[2] is not (0xfd or 0xff) || BinaryPrimitives.ReadUInt16BigEndian(datagram[3..]) != 0
            || datagram[13] != 1 || datagram[19..22].IndexOfAnyExcept((byte)0) >= 0
            || datagram[25] != 0xfe || datagram[26] != 0xfd || datagram[59] != id.Length) return false;
        int recordLength = BinaryPrimitives.ReadUInt16BigEndian(datagram[11..]);
        int handshakeLength = (datagram[14] << 16) | (datagram[15] << 8) | datagram[16];
        int fragmentLength = (datagram[22] << 16) | (datagram[23] << 8) | datagram[24];
        return recordLength <= datagram.Length - 13 && recordLength >= fragmentLength + 12
            && fragmentLength == handshakeLength && fragmentLength >= 35 + id.Length
            && CryptographicOperations.FixedTimeEquals(datagram.Slice(60, id.Length), id);
    }

    private async Task RunAsync()
    {
        // 多读一个字节，使超长 UDP 报不会以看似完整的合法前缀进入 OpenSSL。
        var receive = new byte[BufferSize + 1];
        var plain = new byte[BufferSize];
        var maintenance = MaintainAsync();
        try
        {
            EndPoint any = new IPEndPoint(IPAddress.Any, 0);
            while (!stop.IsCancellationRequested)
            {
                int generation = Volatile.Read(ref receiveGeneration);
                int size;
                if (!matched)
                {
                    var result = await socket.ReceiveFromAsync(receive.AsMemory(), SocketFlags.None, any, stop.Token);
                    if (result.RemoteEndPoint is not IPEndPoint client) continue;
                    if (!source.Equals(client.Address))
                    {
                        security?.ObserveUnknownDatagram(client.Address);
                        continue;
                    }
                    size = ValidWireLength(result.ReceivedBytes);
                    if (size == 0 || !MatchesClientHello(receive.AsSpan(0, size), sessionId))
                    {
                        security?.ObserveUnknownDatagram(client.Address);
                        continue;
                    }
                    if (security?.IsBlocked(sourceIp) == true)
                    {
                        lock (gate) FailLocked("security-banned");
                        break;
                    }
                    lock (gate)
                    {
                        socket.Connect(client);
                        handshakeStart = Environment.TickCount64;
                        matched = true;
                        Volatile.Write(ref state, "handshaking");
                    }
                }
                else size = await ReceiveConnectedAsync(receive.AsMemory(), stop.Token);
                if (size == 0) continue;
                if (!ProcessDatagram(receive.AsSpan(0, size), plain, generation)) break;
                if (receiveMode == DtlsReceiveMode.BufferedReader)
                {
                    // 握手与来源绑定在原读者上完成，切档发生在数据报边界，socket 不会有两个并发读取。
                    lock (gate) { if (!peer.IsAuthenticated || failed) continue; }
                    var receiver = new DtlsDatagramReceiver();
                    Volatile.Write(ref queuedReceiver, receiver);
                    await receiver.RunAsync(receive, ReceiveConnectedAsync,
                        () => Volatile.Read(ref receiveGeneration),
                        (data, epoch) => ProcessDatagram(data.Span, plain, epoch), stop.Token);
                    break;
                }
            }
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or ObjectDisposedException)
        { /* UDP 关闭只结束该通道，CSTP 继续收发。 */ }
        finally
        {
            lock (gate) FailLocked(stop.IsCancellationRequested ? "closed" : "handshake-or-io-failure");
            await stop.CancelAsync();
            if (forwardQueue != null) await forwardQueue.DisposeAsync();
            await maintenance;
            socket.Dispose();
            CryptographicOperations.ZeroMemory(plain);
            lock (gate) peer.Dispose();
        }
    }

    private int ValidWireLength(int size)
    {
        if (IsValidWireLength(size)) return size;
        Interlocked.Increment(ref invalidWireDatagrams);
        return 0;
    }

    internal static bool IsValidWireLength(int size) => size is > 0 and <= BufferSize;

    // 两档都只 await 一次；收包统计包装器复用异步状态，避免每次挂起再多分配一个 Task。
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ReceiveConnectedAsync(Memory<byte> buffer, CancellationToken token)
    {
        receiveTimings.BeforeReceive();
        int count = await socket.ReceiveAsync(buffer, SocketFlags.None, token);
        receiveTimings.AfterReceive();
        return ValidWireLength(count);
    }

    internal bool ProcessDatagram(ReadOnlySpan<byte> datagram, byte[] plain, int generation)
    {
        var sample = receiveTimings.BeginProcessing();
        try { return ReadDatagram(datagram, plain, generation, ref sample); }
        finally { sample.Complete(); }
    }

    private bool ReadDatagram(ReadOnlySpan<byte> datagram, byte[] plain, int generation,
        ref DtlsReceiveTimings.ProcessingSample sample)
    {
        using (sample.Enter(gate))
        {
            if (failed || stop.IsCancellationRequested) return false;
            if (generation != receiveGeneration) return true;
            if (state == "handshaking" && security?.IsBlocked(sourceIp) == true)
            {
                // 只拦未完成的 DTLS 握手。已认证 UDP 及对应的 CSTP 会话保持在线。
                FailLocked("security-banned");
                return false;
            }
            long beforeFeed = sample.Timestamp();
            bool fed = peer.Feed(datagram);
            sample.EndNative(beforeFeed);
            if (!fed) return false;
            if (!peer.IsAuthenticated)
            {
                if (peer.Handshake() == DtlsIoResult.Failed)
                {
                    security?.Record(sourceIp, "dtls", SecurityReasons.DtlsHandshakeFailed);
                    return false;
                }
                if (!FlushWire()) return false;
            }
            if (!peer.IsAuthenticated) return true;
            if (state == "handshaking")
            {
                Volatile.Write(ref state, "authenticated");
                lastProbe = Environment.TickCount64;
                if (SendRecord([(byte)CstpFrameType.DpdRequest]) == DtlsSendResult.UseTls) return false;
            }
        }
        // 明文缓冲只由一个处理者复用；路由/审计可能获取注册表锁，在原生 SSL 锁以外执行。
        while (!stop.IsCancellationRequested)
        {
            int count;
            using (sample.Enter(gate))
            {
                if (failed) return false;
                long beforeRead = sample.Timestamp();
                var result = peer.ReadPlaintext(plain, out count);
                sample.EndNative(beforeRead);
                if (result == DtlsIoResult.Failed || !FlushWire()) { FailLocked("record-failure"); return false; }
                if (result != DtlsIoResult.Success || count == 0) return true;
            }
            ProcessRecord(plain.AsSpan(0, count), generation, ref sample);
        }
        return false;
    }

    private void ProcessRecord(Span<byte> plain, int generation, ref DtlsReceiveTimings.ProcessingSample sample)
    {
        var type = (CstpFrameType)plain[0];
        var payload = plain[1..];
        if (payload.Length > connection.Group.Mtu ||
            type is not (CstpFrameType.Data or CstpFrameType.DpdRequest or CstpFrameType.DpdResponse or CstpFrameType.KeepAlive)
            || (type == CstpFrameType.KeepAlive && !payload.IsEmpty) || (type == CstpFrameType.Data && payload.IsEmpty))
        {
            connection.Drop("invalid-dtls-record");
            return;
        }
        using (sample.Enter(gate))
        {
            if (failed || stop.IsCancellationRequested || generation != receiveGeneration) return;
            // 只有已认证的应用记录才能激活业务路径。TLS 回退后，过时 DPD 响应不会重新抢占。
            if (state != "cstp-fallback" || type == CstpFrameType.Data) SetActiveLocked();
            lastUdp = Environment.TickCount64;
            Interlocked.Exchange(ref connection.LastHeard, lastUdp);
            if (type == CstpFrameType.DpdRequest)
            {
                plain[0] = (byte)CstpFrameType.DpdResponse;
                SendRecord(plain);
            }
        }
        if (type != CstpFrameType.Data) return;
        if (hotPathEnabled)
        {
            if (Ipv4TcpMss.TryClamp(payload, connection.Group.Mtu))
                Interlocked.Increment(ref mssClampedSynPackets);
            // 创建和入队都在 SSL 锁外，已认证的明文独占槽直到单工作者处理完。
            var queue = forwardQueue;
            if (queue == null)
            {
                queue = new(connection.Group.Mtu, () => Volatile.Read(ref receiveGeneration),
                    RouteData, ForwardFailed, stop.Token);
                Volatile.Write(ref forwardQueue, queue);
            }
            queuedForwarding = queue.Enqueue(payload, generation, sample);
            return;
        }
        if (queuedForwarding)
        {
            forwardQueue!.WaitThroughPublished();
            queuedForwarding = false;
        }
        if (!stop.IsCancellationRequested && generation == Volatile.Read(ref receiveGeneration)) RouteData(payload, sample);
    }

    private void RouteData(ReadOnlySpan<byte> payload, DtlsReceiveTimings.ProcessingSample sample)
    {
        long beforeForward = sample.Timestamp();
        registry.RouteFromClient(connection, payload, device, sample.ForwardBreakdown);
        sample.EndForwarding(beforeForward);
        Interlocked.Increment(ref receivedPackets);
        Interlocked.Add(ref receivedBytes, payload.Length);
    }

    private void ForwardFailed(Exception error)
    {
        lock (gate) FailLocked(error is IOException ? "forward-device-failure" : "forward-worker-failure");
        _ = stop.CancelAsync();
    }

    public bool CanBatch => active && hotPathMode == 2 && wireSender.NativeBatchAvailable;

    public void SendBatch(ReadOnlySpan<ReadOnlyMemory<byte>> payloads, Span<DtlsSendResult> results)
    {
        if (payloads.Length is < 2 or > CstpDtlsBatch.MaxPackets || results.Length != payloads.Length)
            throw new ArgumentException("Invalid DTLS batch.");
        results.Fill(DtlsSendResult.UseTls);
        int bytes = 0;
        foreach (var packet in payloads)
        {
            if (packet.Length > connection.Group.Mtu) return;
            bytes += packet.Length;
        }
        Span<int> lengths = stackalloc int[CstpDtlsBatch.MaxPackets];
        int pending = 0;
        var sample = batchPreparationTimings.BeginData(bytes);
        bool batched = false;
        try
        {
            sample.RequestGate();
            using (gate.EnterScope())
            {
                sample.EnteredGate();
                try
                {
                    if (!active || stop.IsCancellationRequested) return;
                    // 收齐 DATA 后管理员可能已退出 C，或进程缓存额度不足。此时沿用单报路径。
                    batched = CanBatch && (batchWire != null || connection.TryRentSendScratch(BatchWireBytes, out batchWire));
                    if (batched)
                    {
                        for (int i = 0; i < payloads.Length; i++)
                        {
                            send[0] = (byte)CstpFrameType.Data;
                            payloads[i].Span.CopyTo(send.AsSpan(1));
                            if (!PrepareBatchData(send.AsSpan(0, payloads[i].Length + 1), i, lengths, results,
                                ref pending, ref sample)) return;
                        }
                        // 最后一次排空后仍持 SSL 锁，下一条 DPD 或 TLS 接管不能抢先取得次序。
                        wireSender.Order.Enter();
                    }
                }
                finally { sample.LeavingGate(); }
            }
            if (!batched)
            {
                for (int i = 0; i < payloads.Length; i++)
                {
                    results[i] = TrySendData(payloads[i].Span);
                    if (results[i] == DtlsSendResult.UseTls) break;
                }
                return;
            }
            string? failure;
            try
            {
                wireSender.SendBatch(batchWire!, BufferSize, lengths[..pending], results[^pending..]);
                failure = wireSender.Failure;
            }
            finally { wireSender.Order.Exit(); }
            if (failure != null) lock (gate) FailLocked(failure);
        }
        finally
        {
            // 单报回退已经逐个计数。批发送即使在部分提交后异常，也只确认明确完成的项。
            if (batched)
            {
                for (int i = 0; i < results.Length; i++) RecordDataResult(results[i], payloads[i].Length);
                sample.Complete();
            }
        }
    }

    private bool PrepareBatchData(ReadOnlySpan<byte> data, int index, Span<int> lengths, Span<DtlsSendResult> results,
        ref int pending, ref DtlsSendTimings.Sample sample)
    {
        var written = WritePlaintext(data, ref sample);
        if (written == DtlsIoResult.WantWrite)
        {
            sample.WantWrite();
            if (!SubmitPrefixLocked(index, lengths, results, ref pending) || !FlushWire(ref sample)) return false;
            written = WritePlaintext(data, ref sample);
        }
        if (written != DtlsIoResult.Success)
        {
            SubmitPrefixLocked(index, lengths, results, ref pending);
            FailLocked("native-batch-write-failed");
            return false;
        }
        while (true)
        {
            var slot = batchWire!.AsSpan(pending * BufferSize, BufferSize);
            if (DrainCiphertext(slot, out int count, ref sample) != DtlsIoResult.Success || count <= 0)
            {
                SubmitPrefixLocked(index, lengths, results, ref pending);
                FailLocked("native-batch-drain-no-record");
                return false;
            }
            if (ContainsApplicationRecord(slot[..count]))
            {
                lengths[pending++] = count;
                return true;
            }
            // 极少数 SSL_write 可能先生成控制记录。先提交已生成的 DATA 前缀，再发送当前控制报。
            if (!SubmitPrefixLocked(index, lengths, results, ref pending) ||
                SendWireLocked(slot[..count], ref sample) == DtlsSendResult.UseTls) return false;
        }
    }

    // 只检查本地 OpenSSL 生成的 DTLS 1.2 密文报。一个 UDP 报内的控制记录和应用记录不可拆开投递。
    private static bool ContainsApplicationRecord(ReadOnlySpan<byte> datagram)
    {
        while (datagram.Length >= 13)
        {
            int size = 13 + BinaryPrimitives.ReadUInt16BigEndian(datagram[11..]);
            if (size > datagram.Length) break;
            if (datagram[0] == 23) return true;
            datagram = datagram[size..];
        }
        if (!datagram.IsEmpty) throw new InvalidDataException("Invalid native DTLS record.");
        return false;
    }

    private bool SubmitPrefixLocked(int end, Span<int> lengths, Span<DtlsSendResult> results, ref int pending)
    {
        if (pending == 0) return true;
        lock (wireSender.Order)
        {
            wireSender.SendBatch(batchWire!, BufferSize, lengths[..pending], results.Slice(end - pending, pending),
                outsideSsl: false);
            pending = 0;
            if (wireSender.Failure is not string failure) return true;
            FailLocked(failure);
            return false;
        }
    }

    public DtlsSendResult TrySendData(ReadOnlySpan<byte> payload)
    {
        if (!active) return DtlsSendResult.UseTls;
        var sample = sendTimings.BeginData(payload.Length);
        try
        {
            int count;
            sample.RequestGate();
            using (gate.EnterScope())
            {
                sample.EnteredGate();
                try
                {
                    if (!active || stop.IsCancellationRequested || payload.Length > connection.Group.Mtu)
                        return DtlsSendResult.UseTls;
                    bool outside = hotPathEnabled;
                    send[0] = (byte)CstpFrameType.Data;
                    payload.CopyTo(send.AsSpan(1));
                    if (!PrepareRecord(send.AsSpan(0, payload.Length + 1), outside ? dataWire : wire, ref sample, out count))
                        return DtlsSendResult.UseTls;
                    if (!outside)
                        return RecordDataResult(SendWireLocked(count, ref sample), payload.Length);
                    // 始终按 SSL→Order 取得发送次序。独占数据密文后放开 SSL，允许上行并行解密。
                    wireSender.Order.Enter();
                }
                finally { sample.LeavingGate(); }
            }
            DtlsSendResult result;
            string? failure;
            try
            {
                result = wireSender.Send(dataWire.AsSpan(0, count), ref sample, outsideSsl: true);
                failure = wireSender.Failure;
            }
            finally { wireSender.Order.Exit(); }
            // 先交还 Order 再取得 SSL。已成功发送的包立即确认，切回 TLS 不会重复提交。
            if (failure != null)
            {
                sample.RequestGate();
                lock (gate)
                {
                    sample.EnteredGate();
                    try { FailLocked(failure); }
                    finally { sample.LeavingGate(); }
                }
            }
            return RecordDataResult(result, payload.Length);
        }
        finally { sample.Complete(); }
    }

    private DtlsSendResult RecordDataResult(DtlsSendResult result, int length)
    {
        if (result == DtlsSendResult.Dropped) Interlocked.Increment(ref pressureDrops);
        if (result == DtlsSendResult.Sent)
        {
            Interlocked.Increment(ref sentPackets);
            Interlocked.Add(ref sentBytes, length);
        }
        return result;
    }

    private DtlsSendResult SendRecord(ReadOnlySpan<byte> data)
    {
        DtlsSendTimings.Sample control = default;
        return PrepareRecord(data, wire, ref control, out int count)
            ? SendWireLocked(count, ref control) : DtlsSendResult.UseTls;
    }

    private bool PrepareRecord(ReadOnlySpan<byte> data, byte[] destination, ref DtlsSendTimings.Sample sample, out int count)
    {
        count = 0;
        var result = WritePlaintext(data, ref sample);
        if (result == DtlsIoResult.WantWrite)
        {
            sample.WantWrite();
            if (!FlushWire(ref sample)) return false;
            result = WritePlaintext(data, ref sample);
        }
        if (result != DtlsIoResult.Success)
        {
            FailLocked(result switch { DtlsIoResult.WantRead => "native-write-want-read",
                DtlsIoResult.WantWrite => "native-write-want-write", _ => "native-write-failed" });
            return false;
        }
        if (DrainCiphertext(destination, out count, ref sample) == DtlsIoResult.Success && count > 0) return true;
        FailLocked("native-drain-no-record");
        return false;
    }

    private DtlsIoResult WritePlaintext(ReadOnlySpan<byte> data, ref DtlsSendTimings.Sample sample)
    {
        if (!sample.IsEnabled) return peer.WritePlaintext(data);
        long before = sample.Now();
        try { return peer.WritePlaintext(data); }
        finally { sample.Encrypted(before); }
    }

    private DtlsIoResult DrainCiphertext(Span<byte> destination, out int count, ref DtlsSendTimings.Sample sample)
    {
        if (!sample.IsEnabled) return peer.DrainCiphertext(destination, out count, hotPathEnabled);
        long before = sample.Now();
        try { return peer.DrainCiphertext(destination, out count, hotPathEnabled); }
        finally { sample.Drained(before); }
    }

    internal static bool IsSendPressure(SocketError error) => error is SocketError.WouldBlock or
        SocketError.NoBufferSpaceAvailable or SocketError.TryAgain or SocketError.Interrupted;

    private DtlsSendResult SendWireLocked(int count, ref DtlsSendTimings.Sample sample) =>
        SendWireLocked(wire.AsSpan(0, count), ref sample);

    private DtlsSendResult SendWireLocked(ReadOnlySpan<byte> datagram, ref DtlsSendTimings.Sample sample)
    {
        lock (wireSender.Order)
        {
            var result = wireSender.Send(datagram, ref sample, outsideSsl: false);
            if (wireSender.Failure is string failure) FailLocked(failure);
            return result;
        }
    }

    private bool FlushWire()
    {
        DtlsSendTimings.Sample control = default;
        return FlushWire(ref control);
    }

    private bool FlushWire(ref DtlsSendTimings.Sample sample)
    {
        while (true)
        {
            var result = DrainCiphertext(wire, out var count, ref sample);
            if (result == DtlsIoResult.WantRead) return true;
            if (result != DtlsIoResult.Success || count <= 0 || SendWireLocked(count, ref sample) == DtlsSendResult.UseTls) return false;
        }
    }

    public void ObserveTlsData()
    {
        if (active) lock (gate) { if (active) FallBackLocked(); }
        // 包可能已通过工作者的代次检查。等这个有界快照结束才将 TLS DATA 交给 TUN。
        Volatile.Read(ref forwardQueue)?.WaitThroughPublished();
    }

    private void FallBackLocked()
    {
        lock (wireSender.Order)
        {
            active = false;
            // 关闭当前收包代次：已在等候或排队的密文不能在 TLS 接管后重新激活旧路径。
            Interlocked.Increment(ref receiveGeneration);
            Volatile.Write(ref state, "cstp-fallback");
        }
    }

    private void SetActiveLocked()
    {
        if (active) return;
        active = true;
        Volatile.Write(ref state, "dtls");
    }

    private void FailLocked(string reason)
    {
        if (failed) return;
        // 结束通道前等待已交给 UDP 的唯一 DATA。此后才允许关闭 socket 或回退。
        lock (wireSender.Order)
        {
            active = false;
            failed = true;
            Interlocked.Increment(ref receiveGeneration);
            Volatile.Write(ref state, reason);
        }
    }

    private async Task MaintainAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
        int ticks = 0;
        try
        {
            while (await timer.WaitForNextTickAsync(stop.Token))
            {
                // 管理员可以把截止时间置零结束试验；原始截止不可被延长，不在包路径上读文件。
                if (++ticks % 4 == 0)
                {
                    if (Math.Min(deadline, ReadDeadline()) <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                    { lock (gate) FailLocked("trial-ended"); break; }
                    if (receiveMode != DtlsReceiveMode.BufferedReader)
                        receiveTrial.TryPromote(DtlsReceiveTrial.ReadMode());
                    hotPathMode = DtlsReceiveTrial.ReadHotPath();
                }
                lock (gate)
                {
                    if (failed) break;
                    if (!matched) continue;
                    long now = Environment.TickCount64;
                    if (!peer.IsAuthenticated)
                    {
                        if (now - handshakeStart >= 10000)
                        {
                            security?.Record(sourceIp, "dtls", SecurityReasons.DtlsHandshakeTimeout);
                            FailLocked("handshake-timeout");
                            break;
                        }
                        if (peer.HandleTimeout() == DtlsIoResult.Failed || !FlushWire())
                        { FailLocked("handshake-timeout"); break; }
                    }
                    else if (active && now - lastUdp >= 15000) FallBackLocked();
                    else if ((active || state == "authenticated") && now - lastUdp >= 5000 && now - lastProbe >= 5000)
                    {
                        lastProbe = now;
                        if (SendRecord([(byte)CstpFrameType.DpdRequest]) == DtlsSendResult.UseTls) break;
                    }
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { await stop.CancelAsync(); }
    }

    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync();
        await worker;
        // CONNECT 响应可能在启动读者前失败，原生资源和套接字同样需要回收。
        lock (gate)
        {
            FailLocked("closed");
            peer.Dispose();
            socket.Dispose();
            CryptographicOperations.ZeroMemory(send);
            if (batchWire != null)
            {
                connection.ReturnSendScratch(batchWire, BatchWireBytes);
                batchWire = null;
            }
        }
        stop.Dispose();
    }
}
