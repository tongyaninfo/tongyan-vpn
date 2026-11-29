using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class McpAdminRoutes
{
    internal sealed record SettingsInput(bool Enabled, int RetentionDays, int Revision, bool Confirmed = false);
    internal sealed record RevisionInput(int Revision);

    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var group = routes.MapGroup("/mcp");
        var catalog = McpBusinessTools.Catalog.ToDictionary(x => x.Name, x => x.Write, StringComparer.Ordinal);
        group.MapGet("/tools", () => VpnApplication.Ok(McpBusinessTools.Catalog));
        group.MapGet("/settings", (McpNetwork network, McpCleanupWorker worker) =>
            VpnApplication.Ok(View(store.GetMcpSettings(), network, worker)));
        group.MapPut("/settings", (SettingsInput input, HttpContext ctx, McpNetwork network, McpCleanupWorker worker) =>
        {
            if (input.RetentionDays < store.GetMcpSettings().RetentionDays && !input.Confirmed)
                throw StoreFault.Invalid("缩短留存天数前请确认过期调用记录将被清理。");
            var saved = store.UpdateMcpSettings(input.Enabled, input.RetentionDays, input.Revision, Actor(ctx), Cookie(ctx));
            worker.RequestCleanup();
            return VpnApplication.Ok(View(saved, network, worker));
        });
        group.MapGet("/keys", (int? page, int? pageSize) => VpnApplication.Ok(store.ListMcpKeys(page ?? 1, pageSize ?? 50)));
        group.MapPost("/keys", (McpNewKey input, HttpContext ctx) =>
            VpnApplication.Ok(store.CreateMcpKey(input, catalog, Actor(ctx), Cookie(ctx)), 201));
        group.MapPost("/keys/{id}/revoke", (string id, RevisionInput input, HttpContext ctx) =>
        {
            store.RevokeMcpKey(id, input.Revision, Actor(ctx), Cookie(ctx));
            return VpnApplication.Ok(true);
        });
        group.MapDelete("/keys/{id}", (string id, int revision, HttpContext ctx) =>
        {
            store.DeleteMcpKey(id, revision, Actor(ctx), Cookie(ctx));
            return VpnApplication.Ok(true);
        });
        group.MapPost("/keys/{id}/connection-instruction", (string id, RevisionInput input, HttpContext ctx) =>
        {
            var key = store.GetMcpKey(id);
            if (key.Revision != input.Revision || key.RevokedUtc != null ||
                (key.ExpiresUtc != null && DateTimeOffset.Parse(key.ExpiresUtc) <= DateTimeOffset.UtcNow))
                throw StoreFault.Conflict("该 Key 已停用、过期或状态已变更。");
            store.RecordAudit(Actor(ctx), "mcp.key.connection-instruction", key.Id, Cookie(ctx));
            var settings = store.GetMcpSettings();
            return VpnApplication.Ok(new { settings.InstanceId, settings.InstanceName });
        });
        group.MapGet("/calls", (int? page, int? pageSize, string? keyId, string? tool, string? sourceIp,
            bool? success, DateTimeOffset? from, DateTimeOffset? to) =>
            VpnApplication.Ok(store.ListMcpCalls(page ?? 1, pageSize ?? 50, keyId, tool, sourceIp, success, from, to)));
        group.MapGet("/calls/{id}", (string id, HttpContext ctx) => VpnApplication.Ok(store.ReadMcpCall(id, Actor(ctx), Cookie(ctx))));
    }

    private static string Actor(HttpContext ctx) => AdminBoundary.Actor(ctx).Username;
    private static string Cookie(HttpContext ctx) => ctx.Request.Cookies[AdminBoundary.Cookie]!;
    private static object View(McpSettings settings, McpNetwork network, McpCleanupWorker worker) => new
    {
        settings.InstanceId, settings.InstanceName, settings.Enabled, settings.RetentionDays, settings.Revision,
        network.HttpPort, worker.LastCleanupUtc, worker.CleanupError, worker.AuditError
    };
}
