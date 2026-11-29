using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class SessionRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var client = new TunnelClient(store.DataDirectory);
        routes.MapGet("/sessions/recent-send-diagnostics", async (CancellationToken cancel) =>
        {
            var reply = await client.Send(new(Guid.NewGuid().ToString("N"), "sessions.recent-send-diagnostics"), cancel);
            if (!reply.Success || reply.RecentSendDiagnostics == null)
                throw new StoreFault(503, "TUNNEL_UNAVAILABLE", "数据面无法提供最近断开的发送诊断。");
            return VpnApplication.Ok(new { items = reply.RecentSendDiagnostics });
        });
        routes.MapGet("/sessions", async (int? page, int? pageSize, ApiActivityLog events, CancellationToken cancel) =>
        {
            int number = page ?? 1, size = pageSize ?? 50;
            if (number is < 1 or > 1000000 || size is < 1 or > 100) throw StoreFault.Invalid("分页参数无效。");
            TunnelIpcResponse response;
            try
            {
                response = await client.Send(new(Guid.NewGuid().ToString("N"), "sessions", Page: number, PageSize: size), cancel);
                if (!response.Success || response.Sessions == null)
                    throw new StoreFault(503, "TUNNEL_UNAVAILABLE", "数据面无法提供会话。");
                events.Availability("vpn-ipc", "ipc.sessions", false);
            }
            catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE")
            {
                events.Availability("vpn-ipc", "ipc.sessions", true);
                // 保留原有 503 合同。仅在 IPC 调用失败后检查其入口，不用历史会话推算实时人数。
                var reason = File.Exists(client.SocketPath) ? "IPC_UNAVAILABLE" : "IPC_NOT_FOUND";
                return Results.Json(new ApiResult<object>(false, fault.Code, fault.Message, new { reason }), statusCode: 503);
            }
            // 旧 Daemon 返回全量快照；新版已经完成分页，避免再次偏移导致第二页为空。
            var pageRows = response.SessionsTotal.HasValue
                ? response.Sessions
                : response.Sessions.Skip((number - 1) * size).Take(size);
            var items = pageRows.Select(s => new
            {
                s.Id,
                s.UserId,
                s.Username,
                s.GroupName,
                s.Address,
                s.RemoteAddress,
                s.StartedAt,
                s.BytesReceived,
                s.BytesSent,
                s.SendDiagnostics,
                channel = "TLS",
                authMethod = "Password"
            });
            return VpnApplication.Ok(new { items, total = response.SessionsTotal ?? response.Sessions.Length, page = number, pageSize = size });
        });
        routes.MapPost("/sessions/{id}/disconnect", async (string id, DisconnectRequest body, HttpContext ctx) =>
            VpnApplication.Ok(await DisconnectAsync(client, store, id, body, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!)));
    }

    internal static async Task<object> DisconnectAsync(TunnelClient client, VpnStore store, string id, DisconnectRequest body,
        string actor, string credential)
    {
        if (!body.Confirmed || string.IsNullOrWhiteSpace(body.Reason) || body.Reason.Length > 256 || body.Reason.Any(char.IsControl))
            throw StoreFault.Invalid("强制下线须二次确认并填写原因。");
        if (id.Length is < 1 or > 64 || !id.All(char.IsAsciiDigit)) throw StoreFault.Invalid("会话标识无效。");
        // 先持久记录操作意图，仅在数据面确认释放后报告成功。
        string target = id + " " + body.Reason.Trim();
        var requestId = Guid.NewGuid().ToString("N");
        var fields = new Dictionary<string,string> { ["requestId"] = requestId, ["sessionId"] = id };
        store.RecordAudit(actor, "session.disconnect.request", target, credential, fields);
        TunnelIpcResponse response;
        try { response = await client.Send(new(requestId, "disconnect", actor, id, body.Reason.Trim()), CancellationToken.None); }
        catch (StoreFault ex) when (ex.Code == "TUNNEL_UNAVAILABLE")
        {
            store.RecordAudit(actor, "session.disconnect.unconfirmed", target, fields: fields);
            throw;
        }
        store.RecordAudit(actor, response.Success ? "session.disconnect.confirmed" : "session.disconnect.failed", target, fields: fields);
        if (!response.Success) throw response.Code == "NOT_FOUND" ? StoreFault.Missing() : new StoreFault(503, "TUNNEL_UNAVAILABLE", "数据面未确认会话释放。");
        return new { disconnected = true };
    }
}
