using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class ServerMapLocationTests
{
    private const string ServerMapSection = "Vpn:Map:Server:";

    [Fact]
    public async Task ServerMapManualCoordinatesTakePriorityAndRequireAValidPair()
    {
        string directory = Directory.CreateTempSubdirectory("vpn-server-map-test-").FullName;
        var configuration = new ConfigurationManager();
        configuration[ServerMapSection + "Latitude"] = "0";
        configuration[ServerMapSection + "Longitude"] = "120.5";
        configuration[ServerMapSection + "PublicIp"] = "8.8.8.8";
        configuration[ServerMapSection + "Label"] = "合成落点";
        using var adapter = new TongYanIPLocation(new HttpClient(new ServerMapProvider()));
        using var worker = new ServerMapLocationWorker(configuration,
            () => throw new InvalidOperationException("Manual coordinates must not read the provider."),
            () => throw new InvalidOperationException("Manual coordinates must not read the public host."),
            adapter, directory, NullLogger<ServerMapLocationWorker>.Instance, new ServerMapTime(), NoServerMapDns);

        await worker.RefreshAsync(CancellationToken.None);
        var manual = worker.GetSnapshot();
        Assert.Equal("ready", manual.Status);
        Assert.Equal("coordinates", manual.Source);
        Assert.Equal("合成落点", manual.Label);
        Assert.Equal(0, manual.Latitude);
        Assert.Equal(120.5, manual.Longitude);
        configuration[ServerMapSection + "Longitude"] = "181";
        Assert.Equal("unavailable", worker.GetSnapshot().Status);
        Assert.Null(worker.GetSnapshot().Latitude);
    }

    [Fact]
    public async Task ServerMapPublicHostQueriesOnlyPublicDnsResultAndDropsOldTargetOnChange()
    {
        string directory = Directory.CreateTempSubdirectory("vpn-server-map-test-").FullName;
        var configuration = new ConfigurationManager();
        var settings = new IPLocationSettings(true, Host: "location.example", Database: "geolite2");
        string? host = "vpn.example:10443";
        var upstream = new ServerMapProvider();
        using var adapter = new TongYanIPLocation(new HttpClient(upstream));
        using var worker = new ServerMapLocationWorker(configuration, () => settings, () => host,
            adapter, directory, NullLogger<ServerMapLocationWorker>.Instance, new ServerMapTime(),
            (name, _) => Task.FromResult(name switch
            {
                "vpn.example" => new[] { IPAddress.Parse("192.168.0.2"), IPAddress.Parse("8.8.8.8") },
                "new.example" => new[] { IPAddress.Loopback },
                _ => throw new InvalidOperationException("Unexpected DNS look-up.")
            }));

        await worker.RefreshAsync(CancellationToken.None);
        Assert.Equal("https://location.example/?ip=8.8.8.8&db=geolite2&format=json", Assert.Single(upstream.Requests));
        var first = worker.GetSnapshot();
        Assert.Equal("ready", first.Status);
        Assert.Equal("publicHost", first.Source);
        Assert.False(first.Stale);

        host = "vpn.example:20443";
        await worker.RefreshAsync(CancellationToken.None);
        Assert.Equal(first, worker.GetSnapshot());
        Assert.Single(upstream.Requests);

        host = "new.example:10443";
        Assert.Equal("pending", worker.GetSnapshot().Status);
        await worker.RefreshAsync(CancellationToken.None);
        Assert.Equal("unavailable", worker.GetSnapshot().Status);
        Assert.Null(worker.GetSnapshot().Latitude);
        Assert.Single(upstream.Requests);
    }

    [Fact]
    public async Task ServerMapExitCacheSurvivesExpiryAndRetryWithoutExposingAddress()
    {
        string directory = Directory.CreateTempSubdirectory("vpn-server-map-test-").FullName;
        var configuration = new ConfigurationManager();
        var settings = new IPLocationSettings(true, Host: "location.example", Database: "geolite2");
        var time = new ServerMapTime();
        var upstream = new ServerMapProvider();
        using var adapter = new TongYanIPLocation(new HttpClient(upstream));
        ServerMapLocationWorker CreateWorker() => new(configuration, () => settings, () => null,
            adapter, directory, NullLogger<ServerMapLocationWorker>.Instance, time, NoServerMapDns);
        using var worker = CreateWorker();
        await worker.RefreshAsync(CancellationToken.None);
        Assert.Equal("https://location.example/?db=geolite2&format=json", Assert.Single(upstream.Requests));
        var first = worker.GetSnapshot();
        Assert.Equal("ready", first.Status);
        Assert.Equal("egress", first.Source);
        Assert.Equal("合成城市", first.Label);
        Assert.DoesNotContain("8.8.8.8", await File.ReadAllTextAsync(Path.Combine(directory, "vpn.sqlite3.server-map-location.json")));

        using var recovered = CreateWorker();
        await recovered.RefreshAsync(CancellationToken.None);
        Assert.Equal(first, recovered.GetSnapshot());
        Assert.Single(upstream.Requests);
        time.Now = time.Now.AddHours(24);
        upstream.Fail = true;
        await recovered.RefreshAsync(CancellationToken.None);
        Assert.Equal(first with { Stale = true }, recovered.GetSnapshot());
        Assert.Equal(2, upstream.Requests.Count);
        time.Now = time.Now.AddMinutes(14);
        await recovered.RefreshAsync(CancellationToken.None);
        Assert.Equal(2, upstream.Requests.Count);
        time.Now = time.Now.AddMinutes(1);
        upstream.Fail = false;
        await recovered.RefreshAsync(CancellationToken.None);
        Assert.Equal(first with { UpdatedAtUtc = time.Now }, recovered.GetSnapshot());
        Assert.Equal(3, upstream.Requests.Count);

        settings = settings with { Enabled = false, Revision = 2 };
        Assert.Equal("disabled", recovered.GetSnapshot().Status);
        await recovered.RefreshAsync(CancellationToken.None);
        Assert.Equal(3, upstream.Requests.Count);
    }

    [Fact]
    public async Task ServerMapExitLookupUsesUpdatedAdapterSettingsBeforeCacheExpires()
    {
        string directory = Directory.CreateTempSubdirectory("vpn-server-map-test-").FullName;
        var configuration = new ConfigurationManager();
        var settings = new IPLocationSettings(true, Host: "old-location.example", Database: "geolite2");
        var time = new ServerMapTime();
        var upstream = new ServerMapProvider();
        using var adapter = new TongYanIPLocation(new HttpClient(upstream));
        using var worker = new ServerMapLocationWorker(configuration, () => settings, () => null,
            adapter, directory, NullLogger<ServerMapLocationWorker>.Instance, time, NoServerMapDns);

        await worker.RefreshAsync(CancellationToken.None);
        var original = worker.GetSnapshot();
        Assert.Equal("ready", original.Status);
        Assert.Equal("egress", original.Source);
        Assert.False(original.Stale);
        Assert.Equal("https://old-location.example/?db=geolite2&format=json", Assert.Single(upstream.Requests));

        // 故意在缓存仍处于有效期时保存新适配器配置。
        time.Now = time.Now.AddMinutes(1);
        settings = settings with { Protocol = "http", Host = "new-location.example", Port = 8081, Database = "dbip", Revision = 2 };
        upstream.Database = "dbip";
        upstream.City = "新来源城市";
        Assert.Equal(original with { Stale = true }, worker.GetSnapshot());

        await worker.RefreshAsync(CancellationToken.None);
        Assert.Equal("http://new-location.example:8081/?db=dbip&format=json", Assert.Single(upstream.Requests.Skip(1)));
        Assert.Equal(original with { Label = "新来源城市", UpdatedAtUtc = time.Now }, worker.GetSnapshot());

        settings = settings with { Enabled = false, Revision = 3 };
        Assert.Equal("disabled", worker.GetSnapshot().Status);
        Assert.Null(worker.GetSnapshot().Latitude);
        await worker.RefreshAsync(CancellationToken.None);
        Assert.Equal(2, upstream.Requests.Count);
    }

    private static Task<IPAddress[]> NoServerMapDns(string host, CancellationToken token) =>
        throw new InvalidOperationException("This target needs no DNS look-up.");

    private sealed class ServerMapTime : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 11, 27, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class ServerMapProvider : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public bool Fail { get; set; }
        public string Database { get; set; } = "geolite2";
        public string City { get; set; } = "合成城市";

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            if (Fail) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    success = true,
                    data = new
                    {
                        ip = "8.8.8.8",
                        sources = new[] { new { id = Database, status = "success", fields = new { latitude = 31.2, longitude = 121.4, city = City } } }
                    }
                })
            });
        }
    }
}
