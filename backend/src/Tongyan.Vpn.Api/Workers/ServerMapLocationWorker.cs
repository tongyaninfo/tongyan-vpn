using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Options;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class ServerMapLocationWorker : BackgroundService
{
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromHours(24);
    private static readonly TimeSpan FailureBackoff = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan UpdateInterval = TimeSpan.FromSeconds(5);
    private const int MaxCacheBytes = 4096;
    private readonly IConfiguration configuration;
    private readonly Func<IPLocationSettings> readProvider;
    private readonly Func<string?> readPublicHost;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> lookupDns;
    private readonly TongYanIPLocation adapter;
    private readonly ILogger<ServerMapLocationWorker> logger;
    private readonly TimeProvider clock;
    private readonly string cachePath;
    private volatile Schedule? current;

    internal ServerMapLocationWorker(IConfiguration configuration, VpnStore store,
        TongYanIPLocation adapter, ILogger<ServerMapLocationWorker> logger, TimeProvider clock)
        : this(configuration, store.GetIPLocationSettings, () => store.GetSettings()?.ClientHost,
            adapter, store.DataDirectory, logger, clock, Dns.GetHostAddressesAsync) { }

    internal ServerMapLocationWorker(IConfiguration configuration, Func<IPLocationSettings> readProvider,
        Func<string?> readPublicHost, TongYanIPLocation adapter, string dataDirectory,
        ILogger<ServerMapLocationWorker> logger, TimeProvider clock,
        Func<string, CancellationToken, Task<IPAddress[]>> lookupDns)
    {
        this.configuration = configuration;
        this.readProvider = readProvider;
        this.readPublicHost = readPublicHost;
        this.adapter = adapter;
        this.logger = logger;
        this.clock = clock;
        this.lookupDns = lookupDns;
        cachePath = Path.Combine(dataDirectory, "vpn.sqlite3.server-map-location.json");
    }

    public ServerMapLocation GetSnapshot()
    {
        var lookup = ReadLookup();
        var schedule = current;
        var location = schedule?.Lookup == lookup ? schedule.Location : RetainLocation(lookup, schedule);
        return location with
        {
            Label = lookup.Initial.Label ?? location.Label,
            Stale = location.Stale || location.UpdatedAtUtc is { } time && clock.GetUtcNow() - time >= CacheLifetime
        };
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(UpdateInterval, clock);
        do { await RefreshAsync(stoppingToken); }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    internal async Task RefreshAsync(CancellationToken cancellationToken)
    {
        var lookup = ReadLookup();
        var schedule = current;
        if (lookup.Provider is not { } provider)
        {
            if (schedule?.Lookup != lookup) current = new(lookup, lookup.Initial, default);
            return;
        }

        var now = clock.GetUtcNow();
        if (schedule?.Lookup != lookup)
        {
            var location = RetainLocation(lookup, schedule);
            if (location.Status != "ready")
                location = await RestoreAsync(lookup, now, cancellationToken) ?? location;
            if (ReadLookup() != lookup) return;
            var nextAttempt = !location.Stale && location.UpdatedAtUtc is { } time
                ? time.Add(CacheLifetime)
                : now;
            current = schedule = new(lookup, location, nextAttempt);
        }
        if (now < schedule.NextAttempt) return;

        // 请求仅发送至已配置的定位服务。VPN 接入域名只用于解析地址，不建立任何业务连接。
        IPLocationResult? resolved;
        if (lookup.Initial.Source == "egress")
            resolved = await adapter.ResolveSelfAsync(provider, cancellationToken);
        else
        {
            var ip = lookup.Initial.Source == "publicHost"
                ? await ResolveHostAsync(lookup.Address!, provider, cancellationToken)
                : lookup.Address;
            if (lookup.Initial.Source == "publicHost" && ReadLookup() != lookup) return;
            resolved = ip is null ? null : await adapter.ResolveAsync(ip, provider, cancellationToken);
        }
        // 查询期间配置可能已变，旧目标的结果不能覆盖新目标。
        if (ReadLookup() != lookup) return;
        now = clock.GetUtcNow();
        if (resolved is not { Status: "resolved" } ||
            !IPLocationAddress.HasCoordinates(resolved.Latitude, resolved.Longitude))
        {
            var previous = schedule.Location.Status == "ready"
                ? schedule.Location with { Stale = true }
                : lookup.Initial with { Status = "unavailable" };
            current = new(lookup, previous, now.Add(FailureBackoff));
            return;
        }

        var label = SafeLabel(string.Join(" · ", new[] { resolved.Country, resolved.Province, resolved.City }
            .Select(SafeLabel).Where(value => value is not null).Distinct(StringComparer.Ordinal)));
        var success = new ServerMapLocation("ready", resolved.Latitude, resolved.Longitude, label,
            lookup.Initial.Source, now);
        current = new(lookup, success, now.Add(CacheLifetime));
        await SaveAsync(lookup, success, cancellationToken);
    }

    private Lookup ReadLookup()
    {
        var options = ServerMapOptions.Read(configuration);
        var label = SafeLabel(options.Label);
        if (options.Latitude is not null || options.Longitude is not null)
        {
            var latitude = ParseCoordinate(options.Latitude);
            var longitude = ParseCoordinate(options.Longitude);
            return new(IPLocationAddress.HasCoordinates(latitude, longitude)
                ? new("ready", latitude, longitude, label, "coordinates")
                : new("unavailable", Label: label, Source: "coordinates"));
        }

        try
        {
            var source = "egress";
            string? address = null;
            if (options.PublicIp is { } configuredIp)
            {
                source = "publicIp";
                if (IPLocationAddress.Classify(configuredIp, out address) is not null)
                    return new(new("unavailable", Label: label, Source: source));
            }
            else if (readPublicHost() is { Length: > 0 } configuredHost)
            {
                source = "publicHost";
                // 定位只使用主机。更换公网映射端口时复用同一 DNS 采样和缓存。
                if (!VpnClientEndpoint.TryParse(configuredHost, out var endpoint))
                    return new(new("unavailable", Label: label, Source: source));
                address = endpoint.Host;
            }
            var provider = readProvider();
            if (!provider.Enabled) return new(new("disabled", Label: label, Source: source));
            return IPLocationSettingsValidation.TryNormalize(provider, out var normalized)
                ? new(new("pending", Label: label, Source: source), normalized, address)
                : new(new("unavailable", Label: label, Source: source));
        }
        catch (SqliteException) { return new(new("unavailable", Label: label)); }
    }

    private async Task<string?> ResolveHostAsync(string host, IPLocationSettings provider, CancellationToken cancellationToken)
    {
        if (IPLocationAddress.TryParse(host, out _))
            return IPLocationAddress.Classify(host, out var ip) is null ? ip : null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Min(3, provider.TimeoutSeconds)));
        try
        {
            var addresses = await lookupDns(host, timeout.Token);
            foreach (var address in addresses)
                if (IPLocationAddress.Classify(address.ToString(), out var ip) is null) return ip;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        catch (SocketException) { }
        return null;
    }

    private static double? ParseCoordinate(string? text) =>
        double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? number : null;

    private static string? SafeLabel(string? text) =>
        text is { Length: > 0 and <= 128 } && !text.Any(char.IsControl) && !IPLocationAddress.TryParse(text, out _)
            ? text : null;

    private static ServerMapLocation RetainLocation(Lookup lookup, Schedule? previous) =>
        lookup.Provider is not null && previous?.Location.Status == "ready" &&
        lookup.Initial.Source == previous.Lookup.Initial.Source && lookup.Address == previous.Lookup.Address
            ? previous.Location with { Stale = previous.Location.Stale || lookup.Provider != previous.Lookup.Provider }
            : lookup.Initial;

    private async Task<ServerMapLocation?> RestoreAsync(Lookup lookup, DateTimeOffset now, CancellationToken cancellationToken)
    {
        try
        {
            await using var file = new FileStream(cachePath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                MaxCacheBytes, FileOptions.Asynchronous);
            var bytes = new byte[MaxCacheBytes + 1];
            var size = await file.ReadAtLeastAsync(bytes, bytes.Length, false, cancellationToken);
            if (size > MaxCacheBytes) return null;
            var cache = JsonSerializer.Deserialize<CacheEntry>(bytes.AsSpan(0, size), new JsonSerializerOptions { MaxDepth = 8 });
            if (cache is not { Version: 1, Location: { Status: "ready", UpdatedAtUtc: { } time } location } ||
                cache.Target != lookup.TargetFingerprint() || location.Source != lookup.Initial.Source ||
                time > now || !IPLocationAddress.HasCoordinates(location.Latitude, location.Longitude)) return null;
            return location with { Label = SafeLabel(location.Label), Stale = cache.Provider != lookup.ProviderFingerprint() ||
                now - time >= CacheLifetime };
        }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException) { return null; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            logger.LogWarning("服务端地图位置缓存读取失败，将重新解析。");
            return null;
        }
    }

    private async Task SaveAsync(Lookup lookup, ServerMapLocation location, CancellationToken cancellationToken)
    {
        try
        {
            // 只记录位置和配置指纹。替换失败时保留上一份完整的缓存。
            var bytes = JsonSerializer.SerializeToUtf8Bytes(new CacheEntry(1, lookup.TargetFingerprint(),
                lookup.ProviderFingerprint(), location));
            if (bytes.Length > MaxCacheBytes) return;
            var pending = cachePath + ".pending";
            var options = new FileStreamOptions
            {
                Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None,
                Options = FileOptions.Asynchronous | FileOptions.WriteThrough
            };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            await using (var file = new FileStream(pending, options))
                await file.WriteAsync(bytes, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            File.Move(pending, cachePath, overwrite: true);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { logger.LogWarning("服务端地图位置缓存写入失败，将保留内存结果。"); }
    }

    private sealed record Lookup(ServerMapLocation Initial, IPLocationSettings? Provider = null, string? Address = null)
    {
        internal string TargetFingerprint() => Fingerprint(new { Initial.Source, Address });
        internal string ProviderFingerprint() => Fingerprint(Provider);
        private static string Fingerprint<T>(T data) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(data)));
    }

    private sealed record Schedule(Lookup Lookup, ServerMapLocation Location, DateTimeOffset NextAttempt);
    private sealed record CacheEntry(int Version, string Target, string Provider, ServerMapLocation Location);
}
