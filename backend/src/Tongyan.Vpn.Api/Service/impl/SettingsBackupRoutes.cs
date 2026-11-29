using Microsoft.AspNetCore.Http.Features;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Api.Models;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class SettingsBackupRoutes
{
    private static string Actor(HttpContext ctx) => AdminBoundary.Actor(ctx).Username;
    private static string Cookie(HttpContext ctx) => ctx.Request.Cookies[AdminBoundary.Cookie]!;

    internal static void Map(RouteGroupBuilder routes)
    {
        var group = routes.MapGroup("/settings/backups");
        group.MapGet("", (SettingsBackups backups) => VpnApplication.Ok(backups.List()));
        group.MapPost("", (BackupCreateRequest input, SettingsBackups backups, HttpContext ctx) =>
            VpnApplication.Ok(backups.Create(input.Format, Actor(ctx), Cookie(ctx)), 201)).Observe("backup.create");
        group.MapGet("/schedule", (SettingsBackups backups) => VpnApplication.Ok(backups.Schedule()));
        group.MapPut("/schedule", (BackupScheduleInput input, SettingsBackups backups, HttpContext ctx) =>
            VpnApplication.Ok(backups.SaveSchedule(input, Actor(ctx), Cookie(ctx)))).Observe("backup.schedule");
        group.MapPost("/import", async (string format, SettingsBackups backups, HttpContext ctx, CancellationToken ct) =>
        {
            // 只给此上传请求扩大默认 256 KiB，分块传输另由流式读取累计限制。
            if (ctx.Request.ContentLength > SettingsBackupFile.MaxBytes) throw SettingsBackups.TooLarge();
            if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = SettingsBackupFile.MaxBytes + 1L;
            try { return VpnApplication.Ok(await backups.UploadAsync(format, ctx.Request.Body, Actor(ctx), Cookie(ctx), ct), 201); }
            catch (BadHttpRequestException error) when (error.StatusCode == 413) { throw SettingsBackups.TooLarge(); }
        }).Observe("backup.import");
        group.MapGet("/{id}/download", (string id, SettingsBackups backups, HttpContext ctx) =>
        {
            var file = backups.Download(id, Actor(ctx), Cookie(ctx));
            return Results.File(file.Content, "application/octet-stream", file.Name);
        }).Observe("backup.download");
        group.MapGet("/{id}/preview", (string id, SettingsBackups backups, HttpContext ctx) =>
            VpnApplication.Ok(backups.Preview(id, Actor(ctx), Cookie(ctx))));
        group.MapPost("/{id}/restore", async (string id, BackupRestoreRequest input, SettingsBackups backups, VpnStore store,
            ManagementListenerSettings managementListener, SyslogDelivery syslog, RetentionWorker retention, HttpContext ctx) =>
        {
            string actor = Actor(ctx);
            var (previousPort, restoredPort) = await syslog.ChangeConfigurationAsync(
                () => backups.Restore(id, input, actor, Cookie(ctx)), ctx.RequestAborted);
            retention.RequestCleanup();
            string listenerState = previousPort == restoredPort ? "unchanged" :
                await ListenerRoutes.ApplyRestoredPortAsync(store, managementListener, actor, restoredPort);
            return VpnApplication.Ok(new { listenerState });
        }).Observe("backup.restore");
        group.MapDelete("/{id}", (string id, string sha256, SettingsBackups backups, HttpContext ctx) =>
        {
            backups.Remove(id, sha256, Actor(ctx), Cookie(ctx));
            return VpnApplication.Ok(true);
        }).Observe("backup.remove");
    }

    // 由实际处理写操作的模块记录不可用和恢复。校验、预检冲突和用户中止不表示服务故障。
    private static void Observe(this RouteHandlerBuilder route, string operation) =>
        route.AddEndpointFilter(async (call, next) =>
        {
            var http = call.HttpContext;
            var log = http.RequestServices.GetRequiredService<ApiActivityLog>();
            try
            {
                var result = await next(call);
                log.Availability("vpn-backup", operation, false);
                return result;
            }
            catch (BackupDeferredException)
            {
                http.Items["moduleFailureReported"] = true;
                throw;
            }
            catch (Exception ex) when (!http.RequestAborted.IsCancellationRequested &&
                ex is not (OutOfMemoryException or BadHttpRequestException or OperationCanceledException or StoreFault { Status: < 500 }))
            {
                log.Availability("vpn-backup", operation, true);
                http.Items["moduleFailureReported"] = true;
                throw;
            }
        });
}
