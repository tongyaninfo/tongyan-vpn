using System.Globalization;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>每条带新密码的用户通知独占一份短期内存副本。关闭宿主、超时或投递终结即失效。</summary>
internal sealed class MemoryUserMailPasswords : IDisposable
{
    private sealed record Entry(char[] Value, DateTimeOffset Expires);
    private readonly Dictionary<long, Entry> entries = [];
    private readonly TimeProvider clock;
    private readonly int capacity;
    private readonly TimeSpan lifetime;

    public MemoryUserMailPasswords() : this(TimeProvider.System, 2048, TimeSpan.FromHours(1)) { }
    internal MemoryUserMailPasswords(TimeProvider clock, int capacity, TimeSpan lifetime) =>
        (this.clock, this.capacity, this.lifetime) = (clock, capacity, lifetime);

    internal bool Stage(long id, string password)
    {
        lock (entries)
        {
            var now = clock.GetUtcNow();
            if (entries.Count >= capacity) Expire(now);
            if (entries.Count >= capacity || entries.ContainsKey(id)) return false;
            entries.Add(id, new(password.ToCharArray(), now + lifetime));
            return true;
        }
    }

    internal string? Read(string id)
    {
        var key = long.Parse(id, CultureInfo.InvariantCulture);
        lock (entries)
        {
            if (!entries.TryGetValue(key, out var entry)) return null;
            if (entry.Expires > clock.GetUtcNow()) return new string(entry.Value);
            Remove(key);
            return null;
        }
    }

    internal void Forget(long id) { lock (entries) Remove(id); }
    private void Remove(long id)
    {
        if (entries.Remove(id, out var entry)) Array.Clear(entry.Value);
    }
    internal void Prune() { lock (entries) Expire(clock.GetUtcNow()); }
    private void Expire(DateTimeOffset now)
    {
        foreach (var id in entries.Where(item => item.Value.Expires <= now).Select(item => item.Key).ToArray()) Remove(id);
    }

    public void Dispose()
    {
        lock (entries)
        {
            foreach (var entry in entries.Values) Array.Clear(entry.Value);
            entries.Clear();
        }
    }
}
