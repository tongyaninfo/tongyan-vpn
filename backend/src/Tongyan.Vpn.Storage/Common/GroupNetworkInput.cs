using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace Tongyan.Vpn.Storage.Common;

internal static class GroupNetworkInput
{
    public const int AllowedLimit = 128;
    public const int ExcludedLimit = 64;
    private const int TextLimit = 8192;
    private static readonly char[] Separators = [',', '，', '\r', '\n'];

    public static bool IsAddress(string? text) => TryAddress(text, out _);

    public static bool TryNetwork(string? text, out IPNetwork network) =>
        IPNetwork.TryParse(text, out network) && network.BaseAddress.AddressFamily == AddressFamily.InterNetwork &&
        network.ToString() == text;

    private static bool TryAddress(string? text, out uint value)
    {
        value = 0;
        // 禁止 IPv4 简短数字、前导零或 IPv6 映射地址造成不同组件的解释差异。
        if (!IPAddress.TryParse(text, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != text)
            return false;
        value = BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        return true;
    }

    private static StoreFault Invalid() =>
        StoreFault.Invalid("网段格式无效。请填写 IPv4 地址、对齐的 CIDR 或从小到大的 IPv4 地址范围。");

    public static StoreFault TooMany(int limit) => StoreFault.Invalid(limit == ExcludedLimit
        ? "排除路由最多 64 项，地址范围展开后的 CIDR 也计入上限。"
        : "可访问网段最多 128 项，地址范围展开后的 CIDR 也计入上限。");

    public static string[] Normalize(string[]? entries, int limit)
    {
        if (entries is null) throw Invalid();
        if (entries.Length > limit) throw TooMany(limit);
        int characters = 0, count = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<string>();
        foreach (var entry in entries)
        {
            if (entry is null) throw Invalid();
            if (entry.Length > TextLimit - characters) throw StoreFault.Invalid("每份网段列表最多输入 8192 个字符。");
            characters += entry.Length;
            foreach (string token in entry.Split(Separators, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (++count > limit) throw TooMany(limit);
                foreach (var network in Expand(token))
                {
                    if (!seen.Add(network)) continue;
                    if (result.Count == limit) throw TooMany(limit);
                    result.Add(network);
                }
            }
        }
        return result.ToArray();
    }

    private static IEnumerable<string> Expand(string token)
    {
        if (token.Contains('/'))
        {
            if (!TryNetwork(token, out _)) throw Invalid();
            yield return token;
            yield break;
        }

        int dash = token.IndexOf('-');
        if (dash < 0)
        {
            if (!TryAddress(token, out var address)) throw Invalid();
            // 仅独立输入的 .0 地址表示 /24。显式 /32 和范围端点都可精确表示 .0 主机。
            yield return token + ((address & 255) == 0 ? "/24" : "/32");
            yield break;
        }

        if (!TryAddress(token[..dash].Trim(), out var first) || !TryAddress(token[(dash + 1)..].Trim(), out var last) || first > last)
            throw Invalid();
        // 每次取从当前起点开始、完全位于闭区间内的最大对齐 CIDR。64 位运算可表示整个 IPv4 空间。
        for (ulong start = first; start <= last;)
        {
            int hostBits = Math.Min(BitOperations.TrailingZeroCount((uint)start), BitOperations.Log2(last - start + 1));
            yield return $"{FormatAddress((uint)start)}/{32 - hostBits}";
            start += 1UL << hostBits;
        }
    }

    private static string FormatAddress(uint address)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, address);
        return new IPAddress(bytes).ToString();
    }
}
