using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Tongyan.Vpn.Shared.Common;

public static class SecurityIpAddress
{
    public static string Normalize(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) return address.MapToIPv4().ToString();
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
            return new IPAddress(address.GetAddressBytes()).ToString();
        return address.ToString();
    }

    public static bool TryNormalize(string? input, out string normalized)
    {
        normalized = "";
        var value = input.AsSpan().Trim();
        if (value.Length is < 2 or > 45 || value.IndexOfAnyExcept("0123456789abcdefABCDEF:.") >= 0) return false;

        int lastColon = value.LastIndexOf(':');
        // IPAddress 兼容历史 IPv4 简写及进制写法。筛选和 IPv6 的嵌入 IPv4 都要求四段明确的十进制。
        if ((lastColon < 0 || value.Contains('.')) && !FullIpv4(value[(lastColon + 1)..])) return false;
        if (!IPAddress.TryParse(value, out var address)) return false;
        normalized = Normalize(address);
        return true;
    }

    private static bool FullIpv4(ReadOnlySpan<char> value)
    {
        int count = 0;
        foreach (var range in value.Split('.'))
        {
            var octet = value[range];
            if (octet.IsEmpty || (octet.Length > 1 && octet[0] == '0') ||
                !byte.TryParse(octet, NumberStyles.None, CultureInfo.InvariantCulture, out _)) return false;
            count++;
        }
        return count == 4;
    }
}
