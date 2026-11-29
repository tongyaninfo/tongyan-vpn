using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Models;

internal sealed class SessionAuditQuery
{
    public int? Page { get; init; }
    public int? PageSize { get; init; }
    public string? UserId { get; init; }
    public string? Username { get; init; }
    public string? GroupName { get; init; }
    public string? SourceIp { get; init; }
    public string? TargetIp { get; init; }
    public string? From { get; init; }
    public string? To { get; init; }

    internal SessionAuditFilter GetFilter()
    {
        if (Page is < 1 or > 1_000_000 || PageSize is < 1 or > 100)
            throw StoreFault.Invalid("分页参数无效。");
        if (UserId != null && !QueryValues.IsId(UserId)) throw StoreFault.Invalid("用户标识无效。");
        var from = From == null ? (DateTimeOffset?)null : QueryValues.ParseTime(From);
        var to = To == null ? (DateTimeOffset?)null : QueryValues.ParseTime(To);
        return new(UserId, Username?.Trim(), GroupName?.Trim(), SourceIp, TargetIp, from, to);
    }
}
