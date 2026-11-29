using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Tongyan.Vpn.Shared.Common;

public sealed record VpnClientEndpoint
{
    private const int MaxHostLength = 253;
    private const int MaxAuthorityLength = MaxHostLength + 6;

    private VpnClientEndpoint(string host, int? port) => (Host, Port) = (host, port);

    public string Host { get; }
    public int? Port { get; }
    public string Authority => (Host.Contains(':') ? $"[{Host}]" : Host) +
        (Port is int port ? ":" + port.ToString(CultureInfo.InvariantCulture) : "");

    public static bool TryNormalize(string? input, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(input)) return true;
        if (!TryParse(input, out var endpoint)) return false;
        // 不带端口时继续沿用纯主机存储，显式端口则要保留，包括 HTTPS 默认端口 443。
        normalized = endpoint.Port.HasValue ? endpoint.Authority : endpoint.Host;
        return true;
    }

    public static bool TryParse(string? input, [NotNullWhen(true)] out VpnClientEndpoint? endpoint)
    {
        endpoint = null;
        string value = input?.Trim() ?? "";
        if (value.Length is 0 or > MaxAuthorityLength || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) ||
            value.IndexOfAny(['*', '/', '\\', '?', '#', '@', '%']) >= 0) return false;

        int separator = value.IndexOf(':');
        string host;
        int? port = null;
        if (value.StartsWith('['))
        {
            int close = value.IndexOf(']');
            if (close < 2 || close + 1 >= value.Length || value[close + 1] != ':' ||
                !TryReadPort(value.AsSpan(close + 2), out port) || !TryNormalizeIpv6(value[1..close], out host)) return false;
        }
        else if (separator >= 0 && value.IndexOf(':', separator + 1) >= 0)
        {
            // 裸 IPv6 的末段属于地址。给 IPv6 指定端口时须加方括号。
            if (!TryNormalizeIpv6(value, out host)) return false;
        }
        else
        {
            if (separator >= 0 && !TryReadPort(value.AsSpan(separator + 1), out port)) return false;
            if (!TryNormalizeHost(separator < 0 ? value : value[..separator], out host)) return false;
        }
        endpoint = new(host, port);
        return true;
    }

    private static bool TryReadPort(ReadOnlySpan<char> value, out int? port)
    {
        port = null;
        if (value.Length is 0 or > 5 || value.IndexOfAnyExcept("0123456789") >= 0 ||
            !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var result) || result is < 1 or > 65535) return false;
        port = result;
        return true;
    }

    private static bool TryNormalizeIpv6(string value, out string host)
    {
        host = "";
        if (value.AsSpan().IndexOfAnyExcept("0123456789abcdefABCDEF:.") >= 0 ||
            !IPAddress.TryParse(value, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
        host = ip.ToString();
        return true;
    }

    private static bool TryNormalizeHost(string value, out string host)
    {
        host = "";
        if (value.Length is 0 or > MaxHostLength || value.IndexOfAny(['[', ']']) >= 0) return false;
        if (IPAddress.TryParse(value, out var ip))
        {
            // 只接受点分十进制，保持与原接入主机的校验规则一致。
            if (ip.AddressFamily != AddressFamily.InterNetwork || value != ip.ToString()) return false;
            host = value;
            return true;
        }

        try { host = new IdnMapping().GetAscii(value).ToLowerInvariant(); }
        catch (ArgumentException) { return false; }
        if (host.EndsWith('.')) host = host[..^1];
        return host.Length is > 0 and <= MaxHostLength && !host.All(c => char.IsAsciiDigit(c) || c == '.') &&
            host.Split('.').All(label => label.Length is > 0 and <= 63 && label[0] != '-' && label[^1] != '-' &&
                label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
    }
}
