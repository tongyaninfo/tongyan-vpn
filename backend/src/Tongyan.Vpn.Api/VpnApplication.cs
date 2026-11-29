using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tongyan.Vpn.Api.Service;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api;

public static class VpnApplication
{
    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configure = null)
    {
        var builder = WebApplication.CreateBuilder(args);
        // 本机控制台消费变慢时只影响普通诊断，不能让请求线程等待输出队列。
        builder.Logging.AddConsole(o => o.QueueFullMode = Microsoft.Extensions.Logging.Console.ConsoleLoggerQueueFullMode.DropWrite);
        // 框架的请求起止日志会附上查询串，避免把账号和内网目标写入会话留存策略之外的宿主日志。
        builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
        // SDK 的调试跟踪可能包含协议报文。完整内容仅进入专用加密审计库。
        builder.Logging.AddFilter("ModelContextProtocol", LogLevel.None);
        configure?.Invoke(builder);
        var config = builder.Configuration;
        var data = config["Vpn:DataDirectory"] ?? Tongyan.Vpn.Shared.Common.VpnPaths.DataDirectory;
        var listen = config["Vpn:ManagementAddress"] is { } address ? IPAddress.Parse(address) : IPAddress.Any;
        var setupWorkstation = AdminBoundary.ParseSetupAddress(config["Vpn:SetupAllowedAddress"]);
        var store = new VpnStore(data);
        store.Migrate();
        var certificate = new ServerTlsIdentity(store);
        var management = new ManagementListenerSettings(store, listen, config.GetValue("Vpn:ManagementPort", 8443),
            config.GetValue<int?>("Vpn:McpHttpPort"));
        var mcpNetwork = McpNetwork.From(config, management.ListeningPort);
        if (mcpNetwork.HttpPort is int httpPort && store.GetSettings()?.VpnPort == httpPort)
            throw new InvalidOperationException("MCP HTTP 监听与已配置的 VPN 端口冲突，请使用独立端口。");
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxRequestBodySize = 256 * 1024;
            options.AddServerHeader = false;
            management.Configure(options, config.GetSection("Kestrel"), certificate);
            if (mcpNetwork.HttpPort is int port)
                options.Listen(mcpNetwork.HttpAddress, port);
        });
        builder.Services.Configure<Microsoft.AspNetCore.Routing.RouteHandlerOptions>(o => o.ThrowOnBadRequest = true);
        builder.Services.AddSingleton(store);
        builder.Services.AddSignalR();
        builder.Services.AddSingleton(sp => new ClientMapWorker(new TunnelClient(store.DataDirectory).Send,
            sp.GetRequiredService<TimeProvider>()));
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ClientMapWorker>());
        builder.Services.AddSingleton<AdminRealtimeWorker>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<AdminRealtimeWorker>());
        builder.Services.AddSingleton(certificate);
        builder.Services.AddSingleton(management);
        builder.Services.AddSingleton(mcpNetwork);
        McpProtocol.Register(builder.Services);
        builder.Services.AddSingleton<McpBoundary>();
        builder.Services.AddSingleton<McpFileTransfers>();
        builder.Services.AddSingleton<McpCleanupWorker>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<McpCleanupWorker>());
        builder.Services.AddSingleton(_ => new BufferedSyslogActivities(a => store.QueueSyslog(a), store.RecordSyslogDrops,
            writeBatch: store.QueueSyslogBatch));
        builder.Services.AddSingleton<ApiActivityLog>();
        builder.Services.AddSingleton<ILoggerProvider, SyslogFrameworkProvider>();
        builder.Services.AddSingleton(_ => new SyslogDelivery(store, s => new SyslogConnection(s)));
        builder.Services.AddHostedService<ApiInstanceLock>();
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<SettingsBackups>();
        builder.Services.AddHostedService<SettingsBackupWorker>();
        builder.Services.TryAddSingleton<IEmailTransport, SmtpEmailTransport>();
        builder.Services.AddSingleton<MemoryUserMailPasswords>();
        builder.Services.AddSingleton<EmailDelivery>();
        builder.Services.AddHostedService<EmailWorker>();
        builder.Services.AddHostedService<SyslogWorker>();
        builder.Services.AddSingleton<RetentionWorker>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<RetentionWorker>());
        IPLocationRoutes.Add(builder.Services);
        var app = builder.Build();
        var activities = app.Services.GetRequiredService<BufferedSyslogActivities>();
        store.AttachSyslogPublisher(activities);
        app.Lifetime.ApplicationStarted.Register(() => activities.Publish(new("vpn-api", "api.started", 5)));
        app.Lifetime.ApplicationStopping.Register(() => activities.Publish(new("vpn-api", "api.stopping", 5)));
        app.UseWebSockets();
        app.Use((HttpContext ctx, RequestDelegate next) => ctx.Request.Path.StartsWithSegments("/mcp")
            ? ctx.RequestServices.GetRequiredService<McpBoundary>().Invoke(ctx, next)
            : AdminBoundary.Invoke(ctx, next, store, setupWorkstation));
        app.MapMcp("/mcp");
        var routes = app.MapGroup(AdminBoundary.Prefix);
        routes.MapHub<AdminRealtimeHub>("/realtime", options => options.TransportSendTimeout = TimeSpan.FromSeconds(5));
        McpAdminRoutes.Map(routes, store);
        routes.MapGet("/setup/status", () =>
        {
            var settings = store.GetSettings();
            return Ok(new { initialized = settings != null, title = settings?.Title ?? "通研VPN", managementPort = management.ListeningPort });
        });
        routes.MapPost("/setup", async (SetupRequest body, HttpContext ctx, IServer server) =>
            Ok(await management.InitializeAsync(body, certificate, ctx, server.Features.Get<IServerAddressesFeature>()), 201));
        routes.MapPost("/auth/login", (LoginRequest body, HttpContext ctx) =>
        {
            if (VpnStore.InvalidCredentialInput(body.Username, body.Password))
                ctx.RequestServices.GetRequiredService<ApiActivityLog>().Warning("vpn-auth", "admin.login.invalid");
            var session = store.LoginAdmin(body.Username, body.Password, ctx.Connection.RemoteIpAddress?.ToString() ?? "local");
            if (session == null) throw new StoreFault(401, "AUTH_INVALID", "账号、口令或管理权限无效。");
            ctx.Response.Cookies.Append(AdminBoundary.Cookie, session.Cookie, CookieOptions());
            return Ok(session.Identity);
        });
        routes.MapGet("/auth/me", (HttpContext ctx) => Ok(AdminBoundary.Actor(ctx)));
        routes.MapPost("/auth/logout", (HttpContext ctx) =>
        {
            store.Logout(ctx.Request.Cookies[AdminBoundary.Cookie]!, AdminBoundary.Actor(ctx).Username);
            ctx.Response.Cookies.Delete(AdminBoundary.Cookie, CookieOptions());
            return Ok(true);
        });
        routes.MapGet("/settings", () => Ok(certificate.GetSettings()));
        ClientDownloadRoutes.Map(routes, store);
        IPLocationRoutes.Map(routes, store);
        PasswordPolicyRoutes.Map(routes, store);
        routes.MapPut("/settings/certificate", (ServerCertificateRequest body, ApiActivityLog log, HttpContext ctx) =>
        {
            try { return Ok(certificate.Replace(body, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!)); }
            catch (StoreFault fault) when (fault.Status == 400) { log.Warning("vpn-cert", "cert.import.rejected"); throw; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            { log.Warning("vpn-cert", "cert.replace.failed", 3); throw; }
        });
        routes.MapPut("/settings", (SettingsRequest body, HttpContext ctx) => Ok(management.WithVpnPort(body.VpnPort,
            () => certificate.UpdateSettings(body, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!))));
        routes.MapGet("/settings/management-listener", () => Ok(management.Status()));
        routes.MapPut("/settings/management-listener", (ManagementListenerRequest body, HttpContext ctx) =>
            Ok(management.Save(body, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!)));
        routes.MapGet("/users", (int? page, int? pageSize, string? search) => Ok(store.ListUsers(page ?? 1, pageSize ?? 50, search)));
        routes.MapPost("/users", (UserRequest body, HttpContext ctx, MemoryUserMailPasswords passwords) =>
            SaveUser(null, body, ctx, store, passwords));
        routes.MapPut("/users/{id}", (string id, UserRequest body, HttpContext ctx, MemoryUserMailPasswords passwords) =>
            SaveUser(id, body, ctx, store, passwords));
        routes.MapDelete("/users/{id}", (string id, int revision, HttpContext ctx) =>
        { store.DeleteUser(id, revision, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!); return Ok(true); });
        routes.MapGet("/groups", (int? page, int? pageSize) => Ok(store.ListGroups(page ?? 1, pageSize ?? 50)));
        routes.MapPost("/groups", (GroupRequest body, HttpContext ctx) => Ok(store.SaveGroup(null, body, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!), 201));
        routes.MapPut("/groups/{id}", (string id, GroupRequest body, HttpContext ctx) => Ok(store.SaveGroup(id, body, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!)));
        routes.MapDelete("/groups/{id}", (string id, int revision, HttpContext ctx) =>
        { store.DeleteGroup(id, revision, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!); return Ok(true); });
        routes.MapGet("/audit", (int? page, int? pageSize) => Ok(store.ListAudit(page ?? 1, pageSize ?? 50)));
        StaticIpRoutes.Map(routes, store);
        SessionAuditRoutes.Map(routes, store);
        SecurityRoutes.Map(routes, store);
        SettingsBackupRoutes.Map(routes);
        ListenerRoutes.Map(routes, store, management);
        TunNameRoutes.Map(routes, store);
        SessionRoutes.Map(routes, store);
        routes.MapGet("/overview/client-map", async (ClientMapWorker map, CancellationToken cancel) =>
            Ok(await map.ReadAsync(cancel)));
        TrafficRoutes.Map(routes, store);
        SyslogRoutes.Map(routes, store);
        EmailRoutes.Map(routes, store);

        var webRoot = Path.GetFullPath(config["Vpn:WebRoot"] ?? Path.Combine(AppContext.BaseDirectory, "wwwroot"));
        if (Directory.Exists(webRoot))
            app.UseStaticFiles(new StaticFileOptions { FileProvider = new PhysicalFileProvider(webRoot) });
        app.MapFallback(async ctx =>
        {
            if (ctx.Request.Path.StartsWithSegments("/api")) { await AdminBoundary.Fail(ctx, 404, "ROUTE_MISSING", "接口不存在。"); return; }
            string index = Path.Combine(webRoot, "index.html");
            if (!File.Exists(index)) { await AdminBoundary.Fail(ctx, 503, "UI_UNAVAILABLE", "管理台静态文件尚未安装。"); return; }
            ctx.Response.ContentType = "text/html; charset=utf-8";
            await ctx.Response.SendFileAsync(index);
        });
        return app;
    }
    private static CookieOptions CookieOptions() => new() { Path = "/", HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict, MaxAge = TimeSpan.FromHours(8), IsEssential = true };
    private static IResult SaveUser(string? id, UserRequest body, HttpContext ctx, VpnStore store, MemoryUserMailPasswords passwords) =>
        Ok(SaveAccountAndNotify(id, body, store, passwords, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!),
            id == null ? 201 : 200);

    // 管理员和 MCP 共用短期口令交接。提交失败时一并收回已暂存的邮件口令。
    internal static UserInfo SaveAccountAndNotify(string? id, UserRequest body, VpnStore store, MemoryUserMailPasswords passwords,
        string actor, string credential)
    {
        long? stagedId = null;
        bool Stage(long mailId, string password)
        {
            if (!passwords.Stage(mailId, password)) return false;
            stagedId = mailId;
            return true;
        }
        try { return store.SaveUser(id, body, actor, credential, Stage); }
        catch
        {
            if (stagedId.HasValue) passwords.Forget(stagedId.Value);
            throw;
        }
    }
    internal static IResult Ok<T>(T data, int status = 200) => Results.Json(new ApiResult<T>(true, "OK", "", data), statusCode: status);
}
