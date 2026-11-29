using System.Security.Cryptography;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class AccessTickets(TimeProvider clock)
{
    private readonly Dictionary<string, Entry> entries = [];
    private readonly object gate = new();
    private sealed record Entry(VpnIdentity Identity, string Source, DateTimeOffset Expires);

    // 允许客户端在认证和 CONNECT 之间重新建立 TLS；票据仅单次有效并绑定对端地址。
    internal string? Issue(VpnIdentity identity, string source)
    {
        var now = clock.GetUtcNow();
        lock (gate)
        {
            foreach (var key in entries.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToArray())
                entries.Remove(key);
            if (entries.Count >= 1024) return null;
            string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            entries.Add(token, new(identity, source, now.AddMinutes(1)));
            return token;
        }
    }

    internal VpnIdentity? Consume(string? token, string source)
    {
        if (token?.Length != 64) return null;
        lock (gate)
        {
            if (!entries.TryGetValue(token, out var entry) || entry.Source != source) return null;
            entries.Remove(token);
            return entry.Expires > clock.GetUtcNow() ? entry.Identity : null;
        }
    }
}
