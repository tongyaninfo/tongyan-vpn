using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Models;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Service.impl;

internal static partial class McpBusinessTools
{
    private sealed record LiveTrafficQuery(string[]? UserIds = null, string? After = null);
    private sealed record HistoricalTraffic(string From, string To, string? UserId = null);
    private sealed record ResourceQuery(string Id, string? TargetIp = null, string? From = null, string? To = null,
        int Page = 1, int PageSize = 50);
    private sealed record Disconnect(string Id, string Reason, bool Confirmed);
    private sealed record Bindings(string? GroupId = null, string? Search = null, int Page = 1, int PageSize = 50);
    private sealed record CandidateGroups(string? UserId = null, string? Search = null, int Page = 1, int PageSize = 50);
    private sealed record Unbind(string UserId, string GroupId, int Revision, bool Confirmed);
    private sealed record McpIndexFilter(string? KeyId = null, string? Tool = null, string? SourceIp = null,
        bool? Success = null, string? From = null, string? To = null, int Page = 1, int PageSize = 50);
    private static DateTimeOffset? OptionalTime(string? value) => value == null ? null : QueryValues.ParseTime(value);
    private static TunnelClient Tunnel(Call c) => new(c.Store.DataDirectory);

    private static IEnumerable<Registration> NetworkTools()
    {
        const string overview = "实例、总览与流量", sessions = "在线会话与会话审计", bindings = "静态 IP", audit = "管理审计";
        yield return Tool<Empty>("vpn_instance_identity", overview, "读取 VPN 实例身份", false, (c,_) =>
        {
            var settings = c.Store.GetMcpSettings();
            return new { settings.InstanceId, settings.InstanceName };
        });
        yield return AsyncTool<Empty>("vpn_overview", overview, "查询运行概况", false, async (c,_) =>
        {
            var counts = c.Store.GetBusinessOverviewCounts();
            var state = await ListenerState(c);
            int? onlineSessions = null;
            try
            {
                var reply = await Tunnel(c).Send(new(Guid.NewGuid().ToString("N"), "sessions", Page: 1, PageSize: 1), c.Token);
                if (reply.Success && reply.Sessions != null) onlineSessions = reply.SessionsTotal ?? reply.Sessions.Length;
            }
            catch (StoreFault ex) when (ex.Code == "TUNNEL_UNAVAILABLE") { }
            return new { instanceName = c.Store.GetMcpSettings().InstanceName, listener = state, onlineSessions,
                counts.Users, counts.Groups, counts.AdminEvents };
        });
        yield return AsyncTool<LiveTrafficQuery>("vpn_traffic_live", overview, "查询全站或指定账号的实时流量", false, async (c,a) =>
        {
            if (a.UserIds is { } ids && (ids.Length is < 1 or > 100 || ids.Any(id => id == null || !QueryValues.IsId(id)) ||
                ids.Distinct(StringComparer.Ordinal).Count() != ids.Length)) throw StoreFault.Invalid("每次最多可查询 100 个不同的用户标识。");
            var reply = await Tunnel(c).Send(new(Guid.NewGuid().ToString("N"), "traffic", UserIds: a.UserIds,
                After: OptionalTime(a.After)), c.Token);
            return reply.Success && reply.Traffic != null ? reply.Traffic : throw IpcUnavailable();
        });
        yield return Tool<HistoricalTraffic>("vpn_traffic_history", overview, "查询全站或指定账号的历史流量", false, (c,a) =>
        {
            if (a.UserId != null && !QueryValues.IsId(a.UserId)) throw StoreFault.Invalid("用户标识无效。");
            return c.Store.QueryTraffic(QueryValues.ParseTime(a.From), QueryValues.ParseTime(a.To), a.UserId);
        });
        yield return AsyncTool<Pagination>("vpn_sessions_list", sessions, "分页查询在线 VPN 会话", false, async (c,a) =>
        {
            if (a.Page is < 1 or > 1_000_000 || a.PageSize is < 1 or > 100) throw StoreFault.Invalid("分页参数无效。");
            var reply = await Tunnel(c).Send(new(Guid.NewGuid().ToString("N"), "sessions", Page: a.Page, PageSize: a.PageSize), c.Token);
            if (!reply.Success || reply.Sessions == null) throw IpcUnavailable();
            var items = reply.SessionsTotal.HasValue ? reply.Sessions : reply.Sessions.Skip((a.Page-1)*a.PageSize).Take(a.PageSize);
            return new { items, total = reply.SessionsTotal ?? reply.Sessions.Length, a.Page, a.PageSize, channel = "TLS", authMethod = "Password" };
        });
        yield return AsyncTool<Disconnect>("vpn_session_disconnect", sessions, "强制下线指定会话", true,
            async (c,a) => await SessionRoutes.DisconnectAsync(Tunnel(c), c.Store, a.Id, new(a.Reason, a.Confirmed), c.Actor, c.Credential));
        yield return Tool<SessionAuditQuery>("vpn_session_history", sessions, "查询历史会话", false,
            (c,a) => c.Store.QuerySessionAudits(a.GetFilter(), a.Page ?? 1, a.PageSize ?? 50));
        yield return Tool<SessionAuditQuery>("vpn_session_accounts", sessions, "查询接入历史账号", false,
            (c,a) => c.Store.QuerySessionAuditAccounts(a.GetFilter(), a.Page ?? 1, a.PageSize ?? 50));
        yield return Tool<ResourceQuery>("vpn_session_resources", sessions, "查询单次会话访问的目标 IPv4", false, (c,a) =>
        {
            if (!QueryValues.IsId(a.Id)) throw StoreFault.Invalid("会话标识无效。");
            return c.Store.QuerySessionResources(a.Id, new(TargetIp: a.TargetIp, From: OptionalTime(a.From), To: OptionalTime(a.To)),
                a.Page, a.PageSize);
        });
        yield return AsyncTool<Empty>("vpn_audit_collection_status", sessions, "查询会话审计采集状态", false, async (c,_) =>
        {
            var reply = await Tunnel(c).Send(new(Guid.NewGuid().ToString("N"), "audit.resources.status"), c.Token);
            return reply.Success && reply.ResourceAudit != null ? reply.ResourceAudit : throw IpcUnavailable();
        });
        yield return Tool<Empty>("vpn_session_retention_get", sessions, "读取会话审计保留天数", false,
            (c,_) => c.Store.GetSessionAuditRetention(c.Service<RetentionWorker>().DefaultHistoryDays));
        yield return Tool<SessionAuditRetentionRequest>("vpn_session_retention_set", sessions, "修改会话审计保留天数", true, (c,a) =>
        {
            var worker = c.Service<RetentionWorker>();
            var saved = c.Store.SaveSessionAuditRetention(a, worker.DefaultHistoryDays, c.Actor, c.Credential);
            if (saved.Revision != a.Revision) worker.RequestCleanup();
            return saved;
        });
        yield return Tool<Bindings>("vpn_static_ips_list", bindings, "查询静态 IP 绑定", false,
            (c,a) => c.Store.ListStaticIps(a.GroupId, a.Search, a.Page, a.PageSize));
        yield return Tool<Bindings>("vpn_static_ip_users", bindings, "查找可绑定的用户", false,
            (c,a) => c.Store.ListStaticIpUsers(a.GroupId, a.Search, a.Page, a.PageSize));
        yield return Tool<CandidateGroups>("vpn_static_ip_groups", bindings, "查找可绑定的组", false,
            (c,a) => c.Store.ListStaticIpGroups(a.UserId, a.Search, a.Page, a.PageSize));
        yield return Tool<StaticIpRequest>("vpn_static_ip_set", bindings, "新增或修改静态 IP", true,
            (c,a) => c.Store.SaveStaticIp(a, c.Actor, c.Credential));
        yield return Tool<Unbind>("vpn_static_ip_unbind", bindings, "解除静态 IP 绑定", true, (c,a) =>
        {
            Confirm(a.Confirmed);
            c.Store.DeleteStaticIp(a.UserId, a.GroupId, a.Revision, c.Actor, c.Credential);
            return true;
        });
        yield return Tool<Pagination>("vpn_admin_audit_list", audit, "查询管理员操作记录", false,
            (c,a) => c.Store.ListAudit(a.Page, a.PageSize));
        yield return Tool<McpIndexFilter>("vpn_mcp_audit_list", audit, "查询 MCP 调用摘要", false,
            (c,a) => c.Store.ListMcpCalls(a.Page, a.PageSize, a.KeyId, a.Tool, a.SourceIp, a.Success, OptionalTime(a.From), OptionalTime(a.To)));
    }
    private static StoreFault IpcUnavailable() => new(503, "TUNNEL_UNAVAILABLE", "数据面未能提供请求的实时信息。");
    private static async Task<VpnListenerStatus> ListenerState(Call c)
    {
        int? port = null;
        try
        {
            var reply = await Tunnel(c).Send(new(Guid.NewGuid().ToString("N"), "listener.status"), c.Token);
            if (reply.Success && reply.ListeningPort is >= 1 and <= 65535) port = reply.ListeningPort;
        }
        catch (StoreFault ex) when (ex.Code == "TUNNEL_UNAVAILABLE") { }
        return ListenerRoutes.Status(c.Store.GetSettings()!, c.ManagementListener.ListeningPort, port);
    }
}
