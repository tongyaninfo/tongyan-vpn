using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class EmailRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var group = routes.MapGroup("/notifications");
        group.MapGet("/settings", () => VpnApplication.Ok(store.GetEmailSettings()));
        group.MapPut("/settings", (EmailSettingsRequest input, HttpContext ctx) =>
        {
            var saved = store.SaveEmailSettings(input, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!);
            if (saved.Revision == input.Revision) ctx.Items.Remove("auditOperation");
            return VpnApplication.Ok(saved);
        });
        group.MapGet("/messages", (int? page, int? pageSize, string? kind, string? status, string? recipient,
            string? from, string? to) => VpnApplication.Ok(store.ListEmailMessages(page ?? 1, pageSize ?? 50,
            kind, status, recipient, from == null ? null : QueryValues.ParseTime(from), to == null ? null : QueryValues.ParseTime(to))));
        group.MapGet("/messages/{id}", (string id) =>
        {
            if (!QueryValues.IsId(id)) throw StoreFault.Invalid("邮件记录编号无效。");
            return VpnApplication.Ok(store.GetEmailMessage(id));
        });
        group.MapPost("/test", async (EmailTestRequest input, EmailDelivery delivery, HttpContext ctx) =>
        {
            var record = store.QueueTestEmail(input, AdminBoundary.Actor(ctx).Username, ctx.Request.Cookies[AdminBoundary.Cookie]!);
            await delivery.DeliverOneAsync(record.Id, ctx.RequestAborted);
            var detail = store.GetEmailMessage(record.Id);
            if (detail.Record.Status == "accepted") return VpnApplication.Ok(detail);
            if (detail.Record.Status == "pending")
                return Results.Json(new ApiResult<EmailMessageDetail>(false, "EMAIL_HOURLY_LIMIT",
                    "当前小时的发送额度已用完，测试邮件已排队。", detail), statusCode: 429);
            return Results.Json(new ApiResult<EmailMessageDetail>(false, detail.Record.ErrorCode ?? "SMTP_NOT_ACCEPTED",
                "测试邮件尚未获得 SMTP 接受回执，请查看发送记录。", detail), statusCode: 503);
        });
    }
}
