namespace Tongyan.Vpn.Shared.Models;

// 每个片段记录同一会话在 UTC 自然分钟内成功写入 TUN 或进入目标会话发送队列的上行 IPv4 包。
public sealed record SessionResourceSlice(string SessionId, DateTimeOffset MinuteUtc, string TargetIp,
    DateTimeOffset FirstSeenUtc, DateTimeOffset LastSeenUtc, long Packets, long Bytes);
// 同一会话同时最多一个未确认批。重试保留原序号和内容，序号从 1 开始连续递增。
public sealed record SessionAuditBatch(string SessionId, long Sequence, IReadOnlyList<SessionResourceSlice> Resources,
    bool HasGap = false);

public sealed record SessionAuditFilter(string? UserId = null, string? Username = null, string? GroupName = null,
    string? RemoteAddress = null, string? TargetIp = null, DateTimeOffset? From = null, DateTimeOffset? To = null);
public sealed record SessionAuditAccount(string UserId, string Username, long SessionCount, DateTimeOffset LastStartedAt);
public sealed record SessionAuditEntry(string Id, string UserId, string Username, string? GroupId, string GroupName,
    string Address, string RemoteAddress, DateTimeOffset StartedAt, DateTimeOffset? EndedAt, string? Reason,
    long BytesReceived, long BytesSent, string AuditState, long? TargetCount,
    DateTimeOffset? GapFromUtc, DateTimeOffset? GapToUtc);
public sealed record SessionAuditResource(string TargetIp, DateTimeOffset FirstSeenUtc, DateTimeOffset LastSeenUtc,
    long Packets, long Bytes);
public sealed record SessionAuditDetails(SessionAuditEntry Session, Page<SessionAuditResource> Resources);
public sealed record SessionAuditRetention(int Days, int Revision);
public sealed record SessionAuditRetentionRequest(int Days, int Revision, bool Confirmed = false);
