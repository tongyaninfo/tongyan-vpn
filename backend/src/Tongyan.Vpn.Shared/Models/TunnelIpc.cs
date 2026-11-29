namespace Tongyan.Vpn.Shared.Models;

public sealed record TunnelIpcRequest(string RequestId, string Command, string? Actor = null,
    string? SessionId = null, string? Reason = null, int? Revision = null,
    string[]? UserIds = null, DateTimeOffset? After = null, int? Page = null, int? PageSize = null,
    TunNameRequest? TunName = null);

public sealed record TunnelIpcResponse(string RequestId, bool Success, string Code,
    TunnelSessionInfo[]? Sessions = null, int? ListeningPort = null, LiveTraffic? Traffic = null,
    SessionAuditPersistenceStatus? ResourceAudit = null, int? SessionsTotal = null,
    ManagedNetworkStatus? ManagedNetwork = null, RecentSessionSendDiagnostics[]? RecentSendDiagnostics = null,
    TunnelMapPage? MapPage = null, TunNameStatus? TunName = null, SecurityAdmissionStatus? Security = null);

// 修改基于查询时的名称、ifindex 与修订号，只允许操作原来确认过的设备。
public sealed record TunNameRequest(string Name, uint InterfaceIndex, string ExpectedName, bool Confirmed, string Revision);
public sealed record TunNameStatus(string Name, uint InterfaceIndex, bool Editable, string Revision);

// 地图分页只读连接身份与累计量。Generation 在每次上下线时变化，避免拼出跨在线集合的快照。
public sealed record TunnelMapPage(Guid InstanceId, long Generation, int Total, TunnelMapCounter[] Items);
public sealed record TunnelMapCounter(string Id, string UserId, string Username, string GroupName,
    string Address, string RemoteAddress, DateTimeOffset StartedAt, long BytesReceived, long BytesSent);

// 由运行中的数据面报告。Egress 兼容旧版固定接口，新版由系统路由选路并返回 null。
// 数量和时间取自已经成功应用的策略。
public sealed record ManagedNetworkStatus(string Mode, string State, string? Tun, string? Egress,
    string? Reason, int Pools, int NatRules, DateTimeOffset? LastAppliedAt);

// PendingBatches 包含尚在内存累积和等待 SQLite 确认的批次。DroppedPackets 统计超过会话采集容量的包数。
public sealed record SessionAuditPersistenceStatus(int PendingBatches, long WriteFailures, long DroppedPackets,
    DateTimeOffset? LastSuccessUtc, long FinalFlushFailures = 0);

// 统计方向以客户端为参照：Received 为服务端从客户端接收，Sent 为发往客户端。
public sealed record TunnelSessionInfo(string Id, string UserId, string Username, string GroupName,
    string Address, string RemoteAddress, DateTimeOffset StartedAt, long BytesReceived, long BytesSent)
{
    // 新建隧道携带所选组的稳定标识，旧数据面快照可能只有组名。
    public string? GroupId { get; init; }
    // 旧数据面未采集发送诊断。发送计数和队列峰值仅覆盖本次连接。
    public TunnelSendDiagnostics? SendDiagnostics { get; init; }
    // 仅针对显式启用的试验会话。字节按通过记录认证的 DATA 与成功提交至 UDP 的 DATA 分向计数。
    public DtlsTrialDiagnostics? DtlsTrial { get; init; }
}

public sealed record DtlsTrialDiagnostics(string State, long ReceivedPackets, long SentPackets, long ReceivedBytes, long SentBytes)
{
    public int? NegotiatedMtu { get; init; }
    public long? MssClampedSynPackets { get; init; }
    public long SendPressureEvents { get; init; }
    public long SendPressureDrops { get; init; }
    public int? LastSocketError { get; init; }
    public int? LastErrorDatagramBytes { get; init; }
    // 旧 Daemon 没有接收侧的分档与抽样，避免将缺失的观测当作零丢包。
    public DtlsTrialReceiveDiagnostics? Receive { get; init; }
    public DtlsTrialSendDiagnostics? Send { get; init; }
    public DtlsBatchSendDiagnostics? BatchSend { get; init; }
    public DtlsTrialSendDiagnostics? BatchPreparation { get; init; }
    // 0 为基线，1 为锁外发送，2 在 1 的基础上对已有排队 DATA 启用组发。
    public int? HotPathMode { get; init; }
}

// 批量调用的提交量按 Linux 返回的成功前缀逐报累计。单报路径、部分提交与发端等待分别计数。
public sealed record DtlsBatchSendDiagnostics(long Pairs, long Triples, long Fours, long NativeCalls,
    long NativeSubmittedPackets, long PartialCalls, long SingleAttempts, long UnsupportedCalls,
    long SampledNativeCalls, long SampledNativeSubmittedPackets, double SampledNativeTotalUs)
{
    public long NativeCallsInsideSsl { get; init; }
    public double SampledNativeInsideTotalUs { get; init; }
}

// 仅抽样下行 DATA。SocketSendTotalUs 和 SocketPollTotalUs 分别记录系统发送与等待可写的时间。
public sealed record DtlsTrialSendDiagnostics(long SampledDataCalls, long SampledPlaintextBytes,
    double GateWaitTotalUs, double GateHeldTotalUs, double EncryptTotalUs, double DrainTotalUs,
    double SocketSendTotalUs, double SocketPollTotalUs, long SampledSendCalls, long SampledPollCalls,
    long SampledWantWrite)
{
    // 旧诊断包全部在锁内发送。缺少 Outside 字段时默认零，同一字段可计算新旧采样差值。
    public double SocketSendOutsideTotalUs { get; init; }
    public double SocketPollOutsideTotalUs { get; init; }
    public double SocketSendInsideTotalUs => SocketSendTotalUs - SocketSendOutsideTotalUs;
    public double SocketPollInsideTotalUs => SocketPollTotalUs - SocketPollOutsideTotalUs;
}

public sealed record DtlsTrialReceiveDiagnostics(int Mode, int RequestedBufferBytes, int EffectiveBufferBytes,
    bool QueuedReaderActive, int QueuePeakSlots, long QueueFullDrops, long InvalidDatagrams,
    long SampledDatagrams, double GateWaitTotalUs, double NativeTotalUs, double ForwardTotalUs,
    long RepostSamples, double RepostTotalUs)
{
    public DtlsForwardDiagnostics? ForwardBreakdown { get; init; }
    public DtlsForwardQueueDiagnostics? ForwardQueue { get; init; }
}

public sealed record DtlsForwardQueueDiagnostics(int Capacity, int PeakSlots, long FullWaits, long InvalidatedPackets,
    long SampledAdmissions, double AdmissionTotalUs, long SampledDequeues, double QueueDelayTotalUs);

public sealed record DtlsForwardDiagnostics(long RegistryLockSamples, double RegistryLockWaitTotalUs,
    long TunWriteSamples, double TunWriteTotalUs, long AuditSamples, double AuditTotalUs,
    long AccountingSamples, double AccountingTotalUs);

public sealed record TunnelSendDiagnostics(int QueueDepth, int QueuePeak, long QueueFullCount,
    long TlsWriteCount, double? TlsWriteAverageMs, double? TlsWriteMaxMs)
{
    // 旧版 Daemon 只有总队列与 TLS 字段。新增字段可空，避免把未采集显示为零。
    public int? DataQueueCapacity { get; init; }
    public int? DataQueueDepth { get; init; }
    public int? DataQueuePeak { get; init; }
    public long? ProcessBufferBytes { get; init; }
    public long? ProcessBufferLimitBytes { get; init; }
    public long? DataEnqueueAttempts { get; init; }
    public long? DataQueueFullCount { get; init; }
    public long? DataBudgetRejectedCount { get; init; }
    // TUN 下行 DATA 首遇满、实际等待及结果均随会话累计；等待后的最终入队结果仍只计一次。
    public long? TunQueueFirstFullCount { get; init; }
    public long? TunQueueWaitCount { get; init; }
    public long? TunQueueWaitRecoveredCount { get; init; }
    public long? TunQueueWaitTimeoutCount { get; init; }
    public long? TunQueueWaitAbortedCount { get; init; }
    public long? TunQueueWaitBudgetSkippedCount { get; init; }
    public double? TunQueueWaitTotalMs { get; init; }
    public long? ControlEnqueueAttempts { get; init; }
    public long? ControlQueueFullCount { get; init; }
    public long? ControlBudgetRejectedCount { get; init; }
    public long? DataQueueResidenceSamples { get; init; }
    public double? DataQueueResidenceP99Ms { get; init; }
}
