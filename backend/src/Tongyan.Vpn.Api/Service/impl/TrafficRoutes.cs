using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class TrafficRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var client = new TunnelClient(store.DataDirectory);
        routes.MapGet("/traffic/live", async (string? userIds, string? after, ApiActivityLog events, CancellationToken cancel) =>
        {
            var ids = ParseUsers(userIds);
            var cursor = after == null ? (DateTimeOffset?)null : QueryValues.ParseTime(after);
            try
            {
                var result = await client.Send(new TunnelIpcRequest(Guid.NewGuid().ToString("N"), "traffic",
                    UserIds: ids, After: cursor), cancel);
                if (!result.Success || result.Traffic == null)
                    throw new StoreFault(503, "TUNNEL_UNAVAILABLE", "暂时无法读取实时流量。");
                events.Availability("vpn-ipc", "ipc.traffic", false);
                return VpnApplication.Ok(result.Traffic);
            }
            catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE")
            {
                events.Availability("vpn-ipc", "ipc.traffic", true);
                throw;
            }
        });
        routes.MapGet("/traffic/history", (string? from, string? to, string? userId) =>
        {
            if (userId != null && !QueryValues.IsId(userId)) throw StoreFault.Invalid("用户标识无效。");
            return VpnApplication.Ok(store.QueryTraffic(QueryValues.ParseTime(from), QueryValues.ParseTime(to), userId));
        });
    }

    private static string[]? ParseUsers(string? value)
    {
        if (value == null) return null;
        if (value.Length > 1999) throw StoreFault.Invalid("用户列表过长。");
        var ids = value.Split(',');
        if (ids.Length > 100 || !ids.All(QueryValues.IsId) || ids.Distinct(StringComparer.Ordinal).Count() != ids.Length)
            throw StoreFault.Invalid("每次可查询最多 100 个不同的用户标识。");
        return ids;
    }
}
