using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class ListenerRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store, ManagementListenerSettings managementListener)
    {
        var client = new TunnelClient(store.DataDirectory);
        routes.MapGet("/settings/managed-network", async (ApiActivityLog events, CancellationToken cancel) =>
        {
            try
            {
                var reply = await client.Send(new(Guid.NewGuid().ToString("N"), "network.status"), cancel);
                // 旧 Daemon 无此状态；即使 IPC 收到了成功应答，也不能用管理面配置推断生效情况。
                if (!reply.Success || reply.ManagedNetwork is not { } status)
                    throw new StoreFault(503, "TUNNEL_UNAVAILABLE", "数据面未报告托管网络状态。");
                events.Availability("vpn-ipc", "ipc.network", false);
                return VpnApplication.Ok(status);
            }
            catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE")
            {
                events.Availability("vpn-ipc", "ipc.network", true);
                throw;
            }
        });
        routes.MapGet("/settings/vpn-listener", async (ApiActivityLog events, CancellationToken cancel) =>
        {
            int? listening = null;
            try
            {
                var reply = await client.Send(new(Guid.NewGuid().ToString("N"), "listener.status"), cancel);
                if (reply.Success && reply.ListeningPort is >= 1 and <= 65535) listening = reply.ListeningPort;
            }
            catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE") { }
            events.Availability("vpn-ipc", "ipc.listener", listening == null);
            // 即使 IPC 不可用，管理台仍能显示配置值。实际监听端口只能来自 Daemon。
            return VpnApplication.Ok(Status(store.GetSettings()!, managementListener.ListeningPort, listening));
        });
        routes.MapPost("/settings/vpn-listener/apply", async (ApplyVpnListenerRequest body, HttpContext ctx) =>
        {
            var actor = AdminBoundary.Actor(ctx).Username;
            var settings = store.GetSettings()!;
            if (settings.Revision != body.Revision) throw RevisionConflict();
            await ApplyAsync(client, store, managementListener, settings, actor, ctx.Request.Cookies[AdminBoundary.Cookie]!);
            return VpnApplication.Ok(Status(settings, managementListener.ListeningPort, settings.VpnPort));
        });
    }

    // 恢复已在主库事务中提交。端口切换失败时保留旧监听，通过常规设置可重试。
    internal static async Task<string> ApplyRestoredPortAsync(VpnStore store, ManagementListenerSettings managementListener,
        string actor, int expectedPort, string? credential = null)
    {
        try
        {
            var settings = store.GetSettings();
            if (settings == null || settings.VpnPort != expectedPort) return "pending";
            await ApplyAsync(new TunnelClient(store.DataDirectory), store, managementListener, settings, actor, credential);
            return "active";
        }
        catch (Exception ex) when (ex is StoreFault or Microsoft.Data.Sqlite.SqliteException or IOException)
        {
            return "pending";
        }
    }

    internal static async Task ApplyAsync(TunnelClient client, VpnStore store, ManagementListenerSettings managementListener,
        ServerSettings settings, string actor, string? cookie)
    {
        // 从请求到回执保留目标端口，避免管理端口保存与 Daemon 重绑交叉执行。
        using var reserved = managementListener.ReserveVpnPort(settings.VpnPort);
        var id = Guid.NewGuid().ToString("N");
        string target = $"port={settings.VpnPort} revision={settings.Revision} request={id}";
        var fields = new Dictionary<string,string> { ["port"] = settings.VpnPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["revision"] = settings.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture), ["requestId"] = id };
        store.RecordAudit(actor, "vpn.listener.request", target, cookie, fields);

        // 请求一旦发出就等候有界 IPC 回执并审计。浏览器断开不代表 Daemon 已取消操作。
        TunnelIpcResponse reply;
        try { reply = await client.Send(new(id, "listener.apply", actor, Revision: settings.Revision), CancellationToken.None); }
        catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE")
        {
            store.RecordAudit(actor, "vpn.listener.unconfirmed", target, fields: fields);
            throw;
        }
        if (!reply.Success)
        {
            var fault = reply.Code switch
            {
                "STATE_CONFLICT" => RevisionConflict(),
                "LISTENER_PORT_IN_USE" => new StoreFault(409, "LISTENER_PORT_IN_USE", "VPN 端口被占用，请选择其他端口。"),
                "LISTENER_BIND_FAILED" => new StoreFault(503, "LISTENER_BIND_FAILED", "VPN 端口绑定失败，请检查监听权限和配置。"),
                "STORAGE_UNAVAILABLE" => new StoreFault(503, "STORAGE_UNAVAILABLE", "存储或审计暂不可用。"),
                _ => new StoreFault(503, "TUNNEL_UNAVAILABLE", "数据面暂不可用。")
            };
            fields["reasonCode"] = fault.Code;
            store.RecordAudit(actor, "vpn.listener.failed", $"{target} {fault.Code}", fields: fields);
            throw fault;
        }
        if (reply.ListeningPort != settings.VpnPort)
        {
            store.RecordAudit(actor, "vpn.listener.unconfirmed", target, fields: fields);
            throw new StoreFault(503, "TUNNEL_UNAVAILABLE", "数据面未确认应用 VPN 端口。");
        }
        store.RecordAudit(actor, "vpn.listener.applied", target, fields: fields);
        var latest = store.GetSettings()!;
        if (latest.Revision != settings.Revision) throw RevisionConflict();
    }

    private static StoreFault RevisionConflict() => StoreFault.Conflict("记录已变更或不存在，请刷新后重试。");

    internal static VpnListenerStatus Status(ServerSettings settings, int managementPort, int? listening)
    {
        string state = listening == null ? "unavailable" : listening == settings.VpnPort ? "active" : "pending";
        return new(managementPort, settings.VpnPort, listening, state, settings.Revision);
    }
}
