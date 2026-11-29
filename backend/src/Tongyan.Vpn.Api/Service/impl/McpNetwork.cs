using System.Net;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed record McpNetwork(int? HttpPort, IPAddress HttpAddress, IReadOnlySet<IPAddress> TrustedProxies)
{
    internal static McpNetwork From(IConfiguration configuration, int managementPort)
    {
        int? httpPort = configuration.GetValue<int?>("Vpn:McpHttpPort");
        if (httpPort is < 1 or > 65535 || httpPort == managementPort)
            throw new InvalidOperationException("MCP 明文端口须为独立的有效端口。");
        var address = IPAddress.Parse(configuration["Vpn:McpHttpAddress"] ?? "127.0.0.1");
        var proxies = (configuration["Vpn:McpTrustedProxies"] ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(value => Normalize(IPAddress.Parse(value))).ToHashSet();
        return new(httpPort, address, proxies);
    }

    private static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    // 只从实际 TCP 对端开始沿可信代理逐跳回溯。来自普通客户端的转发头只作为原始报文保存。
    internal string SourceIp(HttpContext context)
    {
        if (context.Connection.RemoteIpAddress is not { } peer) return "local";
        var source = Normalize(peer);
        foreach (var hop in context.Request.Headers["X-Forwarded-For"].ToString().Split(',').Reverse())
        {
            if (!TrustedProxies.Contains(source) || !IPAddress.TryParse(hop.Trim(), out var parsed)) break;
            source = Normalize(parsed);
        }
        return source.ToString();
    }
}
