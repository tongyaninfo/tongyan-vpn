using System.Globalization;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class TunNameRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var client = new TunnelClient(store.DataDirectory);
        routes.MapGet("/settings/tun-name", async (CancellationToken cancel) =>
        {
            try
            {
                var reply = await client.Send(new(Guid.NewGuid().ToString("N"), "tun.name.status"), cancel);
                if (reply.Success && reply.TunName is { InterfaceIndex: > 0 } status &&
                    TunNameValidation.IsExistingName(status.Name) && TunNameValidation.IsRevision(status.Revision))
                    return VpnApplication.Ok(status);
            }
            catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE") { }
            throw Unavailable();
        });
        routes.MapPut("/settings/tun-name", async (TunNameRequest request, HttpContext ctx) =>
            VpnApplication.Ok(await Apply(client, store, request, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!)));
    }

    private static async Task<TunNameStatus> Apply(TunnelClient client, VpnStore store, TunNameRequest request, string actor, string cookie)
    {
        if (!request.Confirmed)
            throw StoreFault.Invalid("修改 TUN 接口名称需要确认。");
        if (request.InterfaceIndex == 0 || !TunNameValidation.IsExistingName(request.ExpectedName) ||
            !TunNameValidation.IsRevision(request.Revision))
            throw StoreFault.Invalid("当前 TUN 接口标识无效，请刷新后重试。");
        if (!TunNameValidation.IsNewName(request.Name))
            throw StoreFault.Invalid("TUN 名称须为 1–15 位，以英文字母或数字开头，可包含下划线和连字符，vpn0 为保留名称。");

        var id = Guid.NewGuid().ToString("N");
        var index = request.InterfaceIndex.ToString(CultureInfo.InvariantCulture);
        string target = $"from={request.ExpectedName} to={request.Name} interfaceIndex={index} requestId={id}";
        var fields = new Dictionary<string, string> { ["requestId"] = id };
        store.RecordAudit(actor, "vpn.tun.name.request", target, cookie, fields);

        // 浏览器离开时继续等待数据面结果并写审计。套接字超时不代表宿主操作已撤回。
        TunnelIpcResponse reply;
        try
        {
            reply = await client.Send(new(id, "tun.name.apply", Actor: actor, TunName: request),
                CancellationToken.None, TimeSpan.FromSeconds(60));
        }
        catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE")
        {
            store.RecordAudit(actor, "vpn.tun.name.unconfirmed", target, fields: fields);
            throw Unavailable();
        }
        if (!reply.Success)
        {
            var fault = ApplyFailure(reply.Code);
            fields["reasonCode"] = fault.Code;
            store.RecordAudit(actor, "vpn.tun.name.failed", $"{target} {fault.Code}", fields: fields);
            throw fault;
        }
        if (reply.TunName is not { } actual || actual.InterfaceIndex != request.InterfaceIndex ||
            actual.Name != request.Name || !TunNameValidation.IsRevision(actual.Revision))
        {
            store.RecordAudit(actor, "vpn.tun.name.unconfirmed", target, fields: fields);
            throw new StoreFault(503, "TUN_RENAME_UNAVAILABLE", "数据面未确认 TUN 名称，刷新后可核对实际接口。");
        }

        store.RecordAudit(actor, "vpn.tun.name.applied", target, fields: fields);
        return actual;
    }

    private static StoreFault Unavailable() => new(503, "TUN_RENAME_UNAVAILABLE", "暂时无法确认数据面的 TUN 接口状态。");

    private static StoreFault ApplyFailure(string code) => code switch
    {
        "TUN_NAME_IN_USE" => new(409, code, "该接口名称已被占用。"),
        "TUN_STATE_CONFLICT" => new(409, code, "TUN 接口状态已变化，请刷新后重试。"),
        "TUN_NAME_LOCKED" => new(409, code, "当前 TUN 接口由部署方维护，无法在此修改。"),
        "TUN_ROUTE_UNSAFE" => new(409, code, "当前接口网络配置需要由部署方维护，请核对路由后重试。"),
        "TUN_BUSY" => new(409, code, "数据面正在处理另一项 TUN 操作，请稍后刷新。"),
        "TUN_RENAME_FAILED" => new(503, code, "TUN 名称应用失败，请刷新核对实际接口。"),
        "TUN_ROLLBACK_FAILED" => new(503, code, "TUN 名称变更失败，且未能确认恢复原接口。"),
        "INVALID_REQUEST" => StoreFault.Invalid("TUN 名称变更请求无效。"),
        _ => Unavailable()
    };
}
