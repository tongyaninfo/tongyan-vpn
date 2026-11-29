using Microsoft.AspNetCore.Http.Features;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class StaticIpRoutes
{
    private static string Actor(HttpContext ctx) => AdminBoundary.Actor(ctx).Username;
    private static string Cookie(HttpContext ctx) => ctx.Request.Cookies[AdminBoundary.Cookie]!;

    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var group = routes.MapGroup("/static-ips");
        group.MapGet("", (string? groupId, string? search, int? page, int? pageSize) =>
            VpnApplication.Ok(store.ListStaticIps(groupId, search, page ?? 1, pageSize ?? 50)));
        group.MapGet("/users", (string? groupId, string? search, int? page, int? pageSize) =>
            VpnApplication.Ok(store.ListStaticIpUsers(groupId, search, page ?? 1, pageSize ?? 50)));
        group.MapGet("/groups", (string? userId, string? search, int? page, int? pageSize) =>
            VpnApplication.Ok(store.ListStaticIpGroups(userId, search, page ?? 1, pageSize ?? 50)));
        group.MapPost("", (StaticIpRequest body, HttpContext ctx) =>
            VpnApplication.Ok(store.SaveStaticIp(body, Actor(ctx), Cookie(ctx)), body.Revision == 0 ? 201 : 200));
        group.MapDelete("/{userId}/{groupId}", (string userId, string groupId, int revision, HttpContext ctx) =>
        {
            store.DeleteStaticIp(userId, groupId, revision, Actor(ctx), Cookie(ctx));
            return VpnApplication.Ok(true);
        });
        group.MapGet("/export", (string? groupId, string? search, HttpContext ctx) =>
        {
            var rows = store.ExportStaticIps(groupId, search, Actor(ctx), Cookie(ctx));
            return Results.File(StaticIpCsv.Write(rows), "text/csv; charset=utf-8", "static-ips.csv");
        });
        group.MapPost("/import", async (HttpContext ctx, CancellationToken cancel) =>
        {
            if (ctx.Request.ContentLength > StaticIpCsv.MaxBytes) throw StaticIpCsv.TooLarge();
            if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = StaticIpCsv.MaxBytes + 1L;
            try
            {
                var rows = await StaticIpCsv.ReadAsync(ctx.Request.Body, cancel);
                return VpnApplication.Ok(new { count = store.ImportStaticIps(rows, Actor(ctx), Cookie(ctx)) });
            }
            catch (BadHttpRequestException ex) when (ex.StatusCode == 413) { throw StaticIpCsv.TooLarge(); }
        });
    }
}
