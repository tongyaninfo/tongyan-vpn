namespace Tongyan.Vpn.Shared.Models;

public sealed record McpSettings(string InstanceId, string InstanceName, bool Enabled, int RetentionDays, int Revision);
public sealed record McpKey(string Id, string Name, string Mode, string[] Scopes, string CreatedUtc, string CreatedBy,
    string? ExpiresUtc, string? RevokedUtc, int Revision, string Prefix, string? LastUsedUtc);
public sealed record McpNewKey(string Name, string Mode, string[] Scopes, DateTimeOffset? ExpiresUtc);
public sealed record McpIssuedKey(McpKey Key, string Secret)
{
    public override string ToString() => nameof(McpIssuedKey);
}

// 原文只出现在独立加密审计库和受控详情。列表 DTO 仅含分页索引信息。
public sealed record McpCallStart(string InstanceId, string InstanceName, string SourceIp, string HttpMethod,
    string Url, string RequestHeaders, string RequestBody, string? PeerIp = null)
{
    public override string ToString() => nameof(McpCallStart);
}
public sealed record McpCall(string Id, string InstanceId, string InstanceName, string? KeyId, string? KeyName,
    string StartedUtc, string? FinishedUtc, string SourceIp, string HttpMethod, string? Method, string? Tool,
    int? Status, bool? Success, long? DurationMs);
public sealed record McpCallDetail(McpCall Call, string Url, string RequestHeaders, string RequestBody,
    string? ResponseHeaders, string? ResponseBody, string? PeerIp)
{
    public string[] BusinessAuditIds { get; init; } = [];
    public override string ToString() => nameof(McpCallDetail);
}
