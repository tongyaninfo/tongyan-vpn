using System.Net;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Tongyan.Vpn.Api.Service.impl;

namespace Tongyan.Vpn.Api.Middleware;

internal static class AdminBoundary
{
    internal const string Cookie = "__Host-tongyan-admin";
    internal const string Prefix = "/api/admin/v1";
    internal static AdminIdentity Actor(HttpContext context) => (AdminIdentity)context.Items["admin"]!;
    internal static Task Fail(HttpContext ctx, int status, string code, string message)
    {
        var activity = ctx.RequestServices.GetRequiredService<ApiActivityLog>();
        switch (code)
        {
            case "AUTH_ORIGIN": case "AUTH_CSRF": case "AUTH_REVOKED": case "SETUP_LOCAL_ONLY":
            case "AUTH_LIMIT":
                activity.Warning("vpn-auth", code.ToLowerInvariant().Replace('_', '.'));
                break;
            case "SYSTEM_FAILURE": case "UI_UNAVAILABLE":
                if (!ctx.Items.ContainsKey("moduleFailureReported"))
                    activity.Warning("vpn-api", code.ToLowerInvariant().Replace('_', '.'), 3);
                break;
            case "STORAGE_UNAVAILABLE":
                activity.Availability("vpn-storage", "storage.access", true);
                break;
        }
        ctx.Response.StatusCode = status;
        return ctx.Response.WriteAsJsonAsync(new ApiResult<object>(false, code, message, null));
    }
    internal static async Task Invoke(HttpContext ctx, RequestDelegate next, VpnStore store, IPAddress? setupWorkstation)
    {
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.XContentTypeOptions = "nosniff";
        ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
        ctx.Response.Headers.XFrameOptions = "DENY";
        try
        {
            if (!ctx.Request.IsHttps) { await Fail(ctx, 400, "HTTPS_REQUIRED", "请使用 HTTPS。"); return; }
            string path = (ctx.Request.Path.Value ?? "/").ToLowerInvariant().TrimEnd('/');
            bool api = ctx.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase);
            bool setup = path == Prefix + "/setup" || path == Prefix + "/setup/status";
            bool login = path == Prefix + "/auth/login";
            bool realtime = ctx.Request.Path.StartsWithSegments(Prefix + "/realtime", StringComparison.OrdinalIgnoreCase);
            // HTTP/2 WebSocket 使用 CONNECT。浏览器无法为升级额外加 CSRF 头，两种升级都校验来源和登录会话。
            bool streamConnect = realtime && HttpMethods.IsConnect(ctx.Request.Method) && ctx.WebSockets.IsWebSocketRequest;
            bool writing = !(HttpMethods.IsGet(ctx.Request.Method) || HttpMethods.IsHead(ctx.Request.Method) || streamConnect);
            if ((writing || realtime) && !SameOrigin(ctx.Request)) { await Fail(ctx, 403, "AUTH_ORIGIN", "请求来源无效。"); return; }
            bool initialized = store.IsInitialized();
            if (!initialized && (setup || path == "/setup") && !CanInitialize(ctx, setupWorkstation))
            {
                await Fail(ctx, 403, "SETUP_LOCAL_ONLY", "此来源无权访问首次初始化向导。"); return;
            }
            var admin = store.ReadAdmin(ctx.Request.Cookies[Cookie]);
            if (admin != null) ctx.Items["admin"] = admin;
            if (api)
            {
                if (!setup && !initialized) { await Fail(ctx, 409, "SETUP_REQUIRED", "请先完成系统初始化。"); return; }
                if (!setup && !login && admin == null) { await Fail(ctx, 401, "AUTH_REQUIRED", "请使用管理员账号登录。"); return; }
                if (writing && !setup && !login && !VpnStore.ValidateCsrf(ctx.Request.Headers["X-CSRF-Token"], admin!))
                { await Fail(ctx, 403, "AUTH_CSRF", "会话校验失败。"); return; }
            }
            else if ((HttpMethods.IsGet(ctx.Request.Method) || HttpMethods.IsHead(ctx.Request.Method)) &&
                (path == "" || !Path.HasExtension(path) || path.EndsWith(".html")))
            {
                if (!initialized && path != "/setup") { ctx.Response.Redirect("/setup"); return; }
                if (initialized && path == "/setup") { ctx.Response.Redirect(admin == null ? "/login" : "/"); return; }
                if (initialized && admin == null && path != "/login") { ctx.Response.Redirect("/login"); return; }
                if (initialized && admin != null && path == "/login") { ctx.Response.Redirect("/"); return; }
            }
            if (admin != null && AuditedMutation(ctx.Request)) ctx.Items["auditOperation"] = true;
            await next(ctx);
            // 只有实际带可靠审计的写操作才能作为持久化恢复的依据。
            if (ctx.Response.StatusCode is >= 200 and < 300 && ctx.Items.ContainsKey("auditOperation"))
            {
                var log = ctx.RequestServices.GetRequiredService<ApiActivityLog>();
                log.Availability("vpn-storage", "storage.access", false);
                log.AuditWriteSucceeded();
            }
        }
        catch (StoreFault ex) when (!ctx.Response.HasStarted) { await Fail(ctx, ex.Status, ex.Code, ex.Message); }
        catch (BadHttpRequestException) when (!ctx.Response.HasStarted) { await Fail(ctx, 400, "REQUEST_INVALID", "请求格式无效。"); }
        catch (SqliteException ex) when (!ctx.Response.HasStarted)
        {
            // 来源和 CSRF 校验完成后，已进入受审计的管理事务。磁盘满或全库只读可持续阻断这些写入。
            if (ctx.Items.ContainsKey("auditOperation") && AuditedMutation(ctx.Request))
                ctx.RequestServices.GetRequiredService<ApiActivityLog>().AuditWriteFailed(ex.SqliteErrorCode);
            await Fail(ctx, 503, "STORAGE_UNAVAILABLE", "存储或审计暂不可用。");
        }
        catch (Exception ex) when (!ctx.RequestAborted.IsCancellationRequested && !ctx.Response.HasStarted)
        {
            // 不输出异常正文或请求内容，它们可能含客户端原文或证书输入。
            ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Api").LogError("请求处理失败，异常类型 {Type}，请求编号 {Id}", ex.GetType().Name, ctx.TraceIdentifier);
            await Fail(ctx, 500, "SYSTEM_FAILURE", "系统暂时无法处理请求。");
        }
    }
    private static bool AuditedMutation(HttpRequest request)
    {
        // 导出需要写入可靠审计，即使下载使用 GET。
        if (HttpMethods.IsGet(request.Method) && request.Path == Prefix + "/static-ips/export") return true;
        if (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)) return false;
        var path = request.Path;
        return path == Prefix + "/auth/logout" || path == Prefix + "/settings" ||
            path == Prefix + "/settings/certificate" || path == Prefix + "/settings/session-retention" ||
            path == Prefix + "/settings/tun-name" || path == Prefix + "/settings/management-listener" ||
            path == Prefix + "/settings/client-downloads" || path == Prefix + "/settings/ip-location" ||
            path == Prefix + "/settings/password-policy" ||
            path.StartsWithSegments(Prefix + "/settings/backups") || path.StartsWithSegments(Prefix + "/mcp") ||
            path == Prefix + "/notifications/settings" || path == Prefix + "/notifications/test" ||
            path.StartsWithSegments(Prefix + "/users") ||
            path.StartsWithSegments(Prefix + "/groups") || path.StartsWithSegments(Prefix + "/static-ips") ||
            path == Prefix + "/security/rule" || path.StartsWithSegments(Prefix + "/security/blacklist") ||
            path.StartsWithSegments(Prefix + "/security/login-rule");
    }
    internal static IPAddress? ParseSetupAddress(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        if (IPAddress.TryParse(value, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            && ip.ToString() == value && !IPAddress.IsLoopback(ip) && ip.GetAddressBytes()[0] is > 0 and < 224)
            return ip;
        throw new InvalidOperationException("Vpn:SetupAllowedAddress 必须是单台管理工作站的 IPv4 地址。");
    }
    private static IPAddress? NormalizeAddress(IPAddress? ip) => ip?.IsIPv4MappedToIPv6 == true ? ip.MapToIPv4() : ip;
    private static bool CanInitialize(HttpContext ctx, IPAddress? setupWorkstation)
    {
        var remote = NormalizeAddress(ctx.Connection.RemoteIpAddress);
        string host = ctx.Request.Host.Host.Trim('[', ']');
        IPAddress.TryParse(host, out var hostAddress);
        if (setupWorkstation == null)
            return (remote == null || IPAddress.IsLoopback(remote))
                && (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || hostAddress != null && IPAddress.IsLoopback(hostAddress));

        // 首次授权依据实际 TCP 对端，同时要求浏览器按本连接的服务器 IP 访问，防止 DNS 重绑定。
        return setupWorkstation.Equals(remote) && hostAddress != null
            && hostAddress.Equals(NormalizeAddress(ctx.Connection.LocalIpAddress));
    }
    private static bool SameOrigin(HttpRequest request)
    {
        if (request.Headers["Sec-Fetch-Site"] == "cross-site") return false;
        if (!request.Headers.TryGetValue("Origin", out var origin)) return true;
        return Uri.TryCreate(origin.ToString(), UriKind.Absolute, out var uri) &&
            Uri.TryCreate(request.Scheme + "://" + request.Host, UriKind.Absolute, out var own) &&
            string.Equals(uri.GetLeftPart(UriPartial.Authority), own.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);
    }
}
