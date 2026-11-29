using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Api.Models;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class SessionAuditRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var history = routes.MapGroup("/session-history");
        history.MapGet("", ([AsParameters] SessionAuditQuery query) =>
            VpnApplication.Ok(store.QuerySessionAudits(query.GetFilter(), query.Page ?? 1, query.PageSize ?? 50)));
        history.MapGet("/accounts", ([AsParameters] SessionAuditQuery query) =>
            VpnApplication.Ok(store.QuerySessionAuditAccounts(query.GetFilter(), query.Page ?? 1, query.PageSize ?? 50)));
        history.MapGet("/{id}/resources", (string id, [AsParameters] SessionAuditQuery query) =>
        {
            if (!QueryValues.IsId(id)) throw StoreFault.Invalid("会话标识无效。");
            if (query.UserId != null || query.Username != null || query.GroupName != null || query.SourceIp != null)
                throw StoreFault.Invalid("请在会话列表筛选账号、组或来源 IP。会话详情支持按时间和目标 IP 筛选。");
            return VpnApplication.Ok(store.QuerySessionResources(id, query.GetFilter(), query.Page ?? 1, query.PageSize ?? 50));
        });

        // 查询已入库记录不依赖数据面在线；只有实时采集状态通过 IPC 获取。
        var client = new TunnelClient(store.DataDirectory);
        history.MapGet("/collection-status", async (ApiActivityLog events, CancellationToken cancel) =>
        {
            try
            {
                var result = await client.Send(new(Guid.NewGuid().ToString("N"), "audit.resources.status"), cancel);
                if (!result.Success || result.ResourceAudit == null)
                    throw new StoreFault(503, "TUNNEL_UNAVAILABLE", "暂时无法读取会话审计采集状态。");
                events.Availability("vpn-ipc", "ipc.audit.status", false);
                return VpnApplication.Ok(result.ResourceAudit);
            }
            catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE")
            {
                events.Availability("vpn-ipc", "ipc.audit.status", true);
                throw;
            }
        });
        var settings = routes.MapGroup("/settings/session-retention");
        settings.MapGet("", (RetentionWorker worker) =>
            VpnApplication.Ok(store.GetSessionAuditRetention(worker.DefaultHistoryDays)));
        settings.MapPut("", (SessionAuditRetentionRequest input, RetentionWorker worker, HttpContext ctx) =>
        {
            var saved = store.SaveSessionAuditRetention(input, worker.DefaultHistoryDays,
                AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!);
            if (saved.Revision != input.Revision) worker.RequestCleanup();
            else ctx.Items.Remove("auditOperation"); // 相同值未写审计，不能作为审计存储恢复的依据。
            return VpnApplication.Ok(saved);
        });
    }
}
