using System.Globalization;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class IPLocationRoutes
{
    internal static void Add(IServiceCollection services)
    {
        services.TryAddSingleton(_ => new TongYanIPLocation(new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            MaxConnectionsPerServer = 4,
            MaxResponseHeadersLength = 16,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2)
        }) { Timeout = Timeout.InfiniteTimeSpan }));
        services.AddSingleton<IPLocationResolver>();
        services.AddHostedService(provider => provider.GetRequiredService<IPLocationResolver>());
        services.AddSingleton(provider => new ServerMapLocationWorker(provider.GetRequiredService<IConfiguration>(),
            provider.GetRequiredService<VpnStore>(), provider.GetRequiredService<TongYanIPLocation>(),
            provider.GetRequiredService<ILogger<ServerMapLocationWorker>>(), provider.GetRequiredService<TimeProvider>()));
        services.AddHostedService(provider => provider.GetRequiredService<ServerMapLocationWorker>());
    }

    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        routes.MapGet("/ip-location/server", (ServerMapLocationWorker location) => VpnApplication.Ok(location.GetSnapshot()));
        routes.MapGet("/settings/ip-location", () => VpnApplication.Ok(store.GetIPLocationSettings()));
        routes.MapPut("/settings/ip-location", (IPLocationSettingsInput input, HttpContext context, IPLocationResolver resolver) =>
        {
            var revision = ReadRevision(context.Request, input.Revision);
            if (revision is null) throw new StoreFault(400, "REVISION_REQUIRED", "请提交当前修订号。");
            var settings = new IPLocationSettings(input.Enabled, input.Protocol, input.Host, input.Port,
                input.Database, input.TimeoutSeconds, revision.Value);
            var saved = store.SaveIPLocationSettings(settings, AdminBoundary.Actor(context).Username,
                context.Request.Cookies[AdminBoundary.Cookie]!);
            resolver.Apply(saved);
            return VpnApplication.Ok(saved);
        });
        routes.MapPost("/ip-location/resolve", (IPLocationBatchRequest request, IPLocationResolver resolver) =>
        {
            if (request.Ips is not { Length: > 0 and <= 100 } ips ||
                ips.Any(ip => string.IsNullOrWhiteSpace(ip) || ip.Length > 80))
                throw new StoreFault(400, "IP_LOCATION_INVALID", "每批限 1 至 100 个 IP 地址。");
            return VpnApplication.Ok(resolver.Resolve(ips.Select(ip => ip!.Trim()), store.GetIPLocationSettings()));
        });
    }

    // 与 TongYanLink 一致，修订号可来自请求体或 If-Match。双处提交时必须一致。
    private static long? ReadRevision(HttpRequest request, long? body)
    {
        if (!request.Headers.TryGetValue("If-Match", out var header)) return body > 0 ? body : null;
        if (!long.TryParse(header.ToString().Trim('"'), NumberStyles.None, CultureInfo.InvariantCulture, out long revision)
            || revision < 1 || body.HasValue && body != revision) return null;
        return revision;
    }
}
