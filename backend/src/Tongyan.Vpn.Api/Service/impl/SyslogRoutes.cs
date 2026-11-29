using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Microsoft.Data.Sqlite;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class SyslogRoutes
{
    private static object View(SyslogSettings s) => new { s.Enabled, s.Protocol, s.Host, s.Port, s.IgnoreSslErrors,
        s.Revision, hostname = SyslogMessage.Hostname(Environment.MachineName) };

    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var group = routes.MapGroup("/settings/syslog");
        group.MapGet("", () => VpnApplication.Ok(View(store.GetSyslogSettings())));
        group.MapPut("", async (SyslogSettings input, SyslogDelivery delivery, HttpContext ctx) =>
            VpnApplication.Ok(View(await delivery.SaveAsync(input, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!, ctx.RequestAborted))));
        group.MapGet("/status", (SyslogDelivery delivery) =>
        {
            try { return VpnApplication.Ok(delivery.Status()); }
            catch (Exception ex) when (ex is IOException or SqliteException or UnauthorizedAccessException or InvalidDataException)
            {
                throw new StoreFault(503, "SYSLOG_STATUS_UNAVAILABLE", "暂时无法读取 Syslog 投递状态。");
            }
        });
        group.MapPost("/test", async (SyslogTestRequest input, SyslogDelivery delivery, HttpContext ctx) =>
        {
            var result = await delivery.TestAsync(input.Revision, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!, ctx.RequestAborted);
            return Results.Json(result, statusCode: result.Success ? 200 : 503);
        });
        // 只接受字典中的页面和错误码。限流以固定组合为键，浏览器不能选择目的地址、日志等级或正文。
        var limits = new Dictionary<(string,string),long>();
        group.MapPost("/ui", (SyslogUiRequest request, BufferedSyslogActivities events) =>
        {
            if (request.PageCode is not ("overview" or "sessions" or "session-history" or "users" or "groups" or "static-ips" or "traffic"
                or "audit" or "settings" or "client-downloads" or "settings-backups" or "settings-mcp" or "notifications" or "help"
                or "security-events" or "security-login-failures" or "security-blacklist")
                || request.ErrorCode is not ("render-failed" or "ui-recoverable")) throw StoreFault.Invalid("界面事件无效。");
            lock (limits)
            {
                var key = (request.PageCode, request.ErrorCode);
                if (limits.TryGetValue(key, out long next) && Environment.TickCount64 < next)
                    throw new StoreFault(429, "SYSLOG_BUSY", "相同界面事件过于频繁。");
                limits[key] = Environment.TickCount64 + 10000;
            }
            events.Publish(new("vpn-ui", "ui." + request.ErrorCode, request.ErrorCode == "render-failed" ? 3 : 4,
                new Dictionary<string,string> { ["pageCode"] = request.PageCode, ["errorCode"] = request.ErrorCode }));
            return VpnApplication.Ok(true);
        });
    }
}
