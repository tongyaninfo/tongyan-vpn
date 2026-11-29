namespace Tongyan.Vpn.Shared.Models;

public sealed record SecurityRule(int WindowSeconds, int Threshold, int Revision)
{
    public const int MaxWindowSeconds = 3600;
    public const int MaxThreshold = 1000;
}

public sealed record SecurityLoginRule(int AccountThreshold, int SourceThreshold, int Revision)
{
    public const int MaxThreshold = 1000;
}

public sealed record SecurityLoginFailure(string Id, DateTimeOffset OccurredAt, string Entry,
    string? Username, string? SourceIp, string ReasonCode, DateTimeOffset? AccountLockedUntil,
    DateTimeOffset? SourceLockedUntil);

public sealed record SecurityEvent(string Id, DateTimeOffset OccurredAt, string? SourceIp,
    string Entry, string ReasonCode, string? RequestTarget, bool CountsForBan);

// 在入口采集时绑定规则修订与解封世代。异步重试必须沿用这份输入。
public sealed record SecurityEventInput(SecurityEvent Event, int RuleRevision, string? ReleaseGeneration);

public sealed record SecurityBan(string Id, string SourceIp, DateTimeOffset BannedAt, int TriggerCount,
    string TriggerEventId);

public sealed record SecurityState(SecurityRule Rule, long BanGeneration,
    IReadOnlyDictionary<string, string> ActiveBans, IReadOnlyDictionary<string, string> ReleaseGenerations);

public sealed record SecurityAdmissionStatus(int AppliedRuleRevision, long AppliedBanGeneration,
    int QueueDepth, long WriteFailures, long DroppedEvents, DateTimeOffset? LastSuccessAt);

public sealed record SecurityStatus(bool Available, int SavedRuleRevision, long SavedBanGeneration,
    int? AppliedRuleRevision, long? AppliedBanGeneration, int? QueueDepth, long? WriteFailures,
    long? DroppedEvents, DateTimeOffset? LastSuccessAt);

public sealed record SecurityReleaseRequest(bool Confirmed);
public sealed record SecurityReleaseResult(long BanGeneration);
