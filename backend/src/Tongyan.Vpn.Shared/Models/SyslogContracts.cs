namespace Tongyan.Vpn.Shared.Models;

/// <summary>活动时间在业务发生时确定，重试和跨进程发送均保留原始时间与来源。</summary>
public sealed record SyslogActivity(string AppName, string EventCode, int Severity,
    IReadOnlyDictionary<string, string>? Fields = null)
{
    public DateTimeOffset OccurredAt { get; init; } = DateTimeOffset.UtcNow;
    public long? OriginId { get; init; }
}

public sealed record SyslogSettings(bool Enabled, string Protocol, string Host, int Port, bool IgnoreSslErrors, int Revision);
public sealed record SyslogEnvelope(string EventId, DateTimeOffset OccurredUtc, string MachineName, int ProcessId, SyslogActivity Activity);
public sealed record SyslogStatus(long Pending, long Paused, DateTimeOffset? OldestUtc, string? LastStage,
    DateTimeOffset? LastSuccessUtc, string? LastErrorCode, long ConsecutiveFailures, long Retries, long[] Dropped)
{
    public bool Enabled { get; init; }
}
public sealed record SyslogTestRequest(int Revision);
public sealed record SyslogUiRequest(string PageCode, string ErrorCode);
