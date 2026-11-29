using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class SecurityRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var security = routes.MapGroup("/security");
        security.MapGet("/events", (string? ip, int? page, int? pageSize) =>
            VpnApplication.Ok(store.ListSecurityEvents(ip, page ?? 1, pageSize ?? 50)));
        security.MapGet("/blacklist", (string? ip, int? page, int? pageSize) =>
            VpnApplication.Ok(store.ListSecurityBans(ip, page ?? 1, pageSize ?? 50)));
        security.MapGet("/login-failures", (string? username, string? ip, string? entry, string? from, string? to,
            int? page, int? pageSize) => VpnApplication.Ok(store.ListSecurityLoginFailures(username, ip, entry,
                from == null ? null : QueryValues.ParseTime(from), to == null ? null : QueryValues.ParseTime(to),
                page ?? 1, pageSize ?? 50)));
        security.MapGet("/login-rule", () => VpnApplication.Ok(store.GetSecurityLoginRule()));
        security.MapPut("/login-rule", (SecurityLoginRule input, HttpContext ctx) =>
        {
            var saved = store.SaveSecurityLoginRule(input, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!);
            // 原值保存没有写入审计，不能作为审计存储恢复的依据。
            if (saved.Revision == input.Revision) ctx.Items.Remove("auditOperation");
            return VpnApplication.Ok(saved);
        });
        security.MapGet("/rule", () => VpnApplication.Ok(store.GetSecurityRule()));
        security.MapPut("/rule", (SecurityRule input, HttpContext ctx) =>
        {
            var saved = store.SaveSecurityRule(input, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!);
            if (saved.Revision == input.Revision) ctx.Items.Remove("auditOperation");
            return VpnApplication.Ok(saved);
        });
        security.MapPost("/blacklist/{id}/release", (string id, SecurityReleaseRequest input, HttpContext ctx) =>
        {
            if (!QueryValues.IsId(id)) throw StoreFault.Invalid("封禁标识无效。");
            if (!input.Confirmed) throw StoreFault.Invalid("请确认解封目标 IP。");
            var generation = store.ReleaseSecurityBan(id, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!);
            return VpnApplication.Ok(new SecurityReleaseResult(generation));
        });

        var client = new TunnelClient(store.DataDirectory);
        security.MapGet("/status", async (ApiActivityLog events, CancellationToken cancel) =>
        {
            SecurityAdmissionStatus? applied = null;
            try
            {
                var reply = await client.Send(new(Guid.NewGuid().ToString("N"), "security.status"), cancel,
                    TimeSpan.FromSeconds(1));
                if (reply.Success) applied = reply.Security;
            }
            catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE") { }

            // IPC 不可用时仍能查到已保存版本。是否应用以数据面确认的代数为准。
            var saved = store.ReadSecurityVersion();
            events.Availability("vpn-ipc", "ipc.security.status", applied == null);
            return VpnApplication.Ok(new SecurityStatus(applied != null, saved.RuleRevision, saved.BanGeneration,
                applied?.AppliedRuleRevision, applied?.AppliedBanGeneration, applied?.QueueDepth,
                applied?.WriteFailures, applied?.DroppedEvents, applied?.LastSuccessAt));
        });
    }
}
