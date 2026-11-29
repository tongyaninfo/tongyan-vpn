using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Models;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task BackupPublicationFailureAfterAuthorizationReportsFailureAndRecovery()
    {
        string directory = TemporaryDirectory(), password = Password();
        var observed = new System.Collections.Concurrent.ConcurrentQueue<SyslogActivity>();
        await using (var app = await App(directory, b => b.Host.ConfigureContainer<IServiceCollection>(
            (_, services) => services.AddSingleton(_ => new BufferedSyslogActivities(observed.Enqueue)))))
        {
            using var client = app.GetTestClient();
            client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
            await Data(await client.PostAsJsonAsync("setup", Setup(password)));
            client.DefaultRequestHeaders.Add("X-CSRF-Token", await SignInSyslogAdministrator(client, password));
            const string route = "settings/backups";
            await Data(await client.GetAsync(route));
            // 用同名目录阻止清单的最后一次原子替换。快照和发布授权已完成，文件尚未成功发布。
            string catalog = Path.Combine(directory, "settings-backups", "catalog.json");
            Directory.CreateDirectory(catalog);
            Assert.Equal(HttpStatusCode.InternalServerError, (await client.PostAsJsonAsync(route, new { format = "json" })).StatusCode);
            Directory.Move(catalog, catalog + ".blocked");
            Assert.Empty((await Data(await client.GetAsync(route))).EnumerateArray());
            await Data(await client.PostAsJsonAsync(route, new { format = "json" }));
            Assert.Contains(app.Services.GetRequiredService<VpnStore>().ListAudit().Items, a => a.Action == "backup.publish.authorize");
        }
        Assert.Equal(new[] { ("backup.create.failed", 3), ("backup.published", 5), ("backup.create.recovered", 5) },
            observed.Where(e => e.AppName == "vpn-backup").Select(e => (e.EventCode, e.Severity)));
    }

    [Theory]
    [InlineData("json")]
    [InlineData("sqlite")]
    public async Task BackupRoutesRequirePreviewProtectPreviousConfigurationAndInvalidateSession(string format)
    {
        string dir = TemporaryDirectory(), password = Password();
        await using var app = await App(dir);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        const string route = "settings/backups";
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(route)).StatusCode);
        string csrf = await SignInSyslogAdministrator(client, password);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(route, new { format })).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);
        var manual = await Data(await client.PostAsJsonAsync(route, new { format }));
        string manualUrl = $"{route}/{manual.GetProperty("id").GetString()}";
        using var download = await client.GetAsync(manualUrl + "/download");
        download.EnsureSuccessStatusCode();
        Assert.Equal(1, manual.GetProperty("version").GetInt32());
        Assert.Equal(manual.GetProperty("fileName").GetString(), download.Content.Headers.ContentDisposition?.FileNameStar);
        var bytes = await download.Content.ReadAsByteArrayAsync();
        using var upload = new ByteArrayContent(bytes);
        var uploaded = await Data(await client.PostAsync($"{route}/import?format={format}", upload));
        string uploadUrl = $"{route}/{uploaded.GetProperty("id").GetString()}";
        var sha = uploaded.GetProperty("sha256").GetString();
        var first = await Data(await client.GetAsync(uploadUrl + "/preview"));
        Assert.DoesNotContain("passwordHash", first.GetRawText(), StringComparison.OrdinalIgnoreCase);
        var plan = new BackupScheduleInput(false, "weekly", "09:31", 3, 1, null, "sqlite", 45, 0);
        await Data(await client.PutAsJsonAsync(route + "/schedule", plan));
        async Task<HttpResponseMessage> Restore(JsonElement preview, bool confirmed) => await client.PostAsJsonAsync(
            uploadUrl + "/restore", new { sha256 = sha, targetRevision = preview.GetProperty("targetRevision").GetString(), confirmed });
        Assert.Equal(HttpStatusCode.Conflict, (await Restore(first, true)).StatusCode);
        var current = await Data(await client.GetAsync(uploadUrl + "/preview"));
        Assert.Equal(HttpStatusCode.BadRequest, (await Restore(current, false)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await client.DeleteAsync(manualUrl + "?sha256=stale")).StatusCode);
        // 模拟已发布的文件被外部覆盖，大小不变仍须由摘要检测出来。
        bytes[^1] ^= 1;
        string suffix = format == "json" ? ".json" : ".sqlite3";
        File.WriteAllBytes(Path.Combine(dir, "settings-backups", manual.GetProperty("id").GetString() + suffix), bytes);
        Assert.Equal(HttpStatusCode.Conflict, (await client.GetAsync(manualUrl + "/download")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await client.GetAsync(manualUrl + "/preview")).StatusCode);
        Assert.True((await client.DeleteAsync(manualUrl + "?sha256=" + manual.GetProperty("sha256").GetString())).IsSuccessStatusCode);
        var result = await Data(await Restore(current, true));
        Assert.Equal("unchanged", result.GetProperty("listenerState").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(route)).StatusCode);
        client.DefaultRequestHeaders.Remove("Cookie");
        await SignInSyslogAdministrator(client, password);
        var files = await Data(await client.GetAsync(route));
        Assert.Equal(["beforeRestore", "upload"], files.EnumerateArray().Select(f => f.GetProperty("source").GetString()).Order());
        Assert.Equal("daily", (await Data(await client.GetAsync(route + "/schedule"))).GetProperty("frequency").GetString());
    }

    [Fact]
    public async Task BackupRecoveryReplaysTheScheduleOnlyAfterItsDatabaseReceipt()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        var password = Password();
        store.Setup(Setup(password));
        var cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
        var clock = new ScheduleClock(DateTimeOffset.Parse("2026-12-01T11:00:00Z"));
        var service = new SettingsBackups(store, new(store, IPAddress.Loopback, 8443, null), clock);
        var schedule = new BackupScheduleInput(false, "daily", "08:00", 1, 1, null, "json", 20, 0);
        service.SaveSchedule(schedule, "operator", cookie);
        var imported = store.ExportSettingsBackup("operator", cookie, "json") with {
            Schedule = schedule.Settings with { Frequency = "monthly" } };
        var pending = new PendingScheduleRestore(Guid.NewGuid().ToString("N"), imported.Schedule, clock.Now);
        var intentFile = Path.Combine(store.DataDirectory, "settings-backups", "restore.pending");
        File.WriteAllText(intentFile, JsonSerializer.Serialize(pending));
        var previous = JsonSerializer.SerializeToElement(service.Schedule(), JsonSerializerOptions.Web);
        Assert.Equal("daily", previous.GetProperty("frequency").GetString());
        File.WriteAllText(intentFile, JsonSerializer.Serialize(pending));
        var preview = store.PreviewSettingsBackup(imported, "operator", cookie);
        var observed = new List<SyslogActivity>();
        await using (var events = new BufferedSyslogActivities(observed.Add))
        {
            store.AttachSyslogPublisher(events);
            store.ImportSettingsBackup(imported, "operator", cookie, preview.State, "json", pending.OperationId);
            var replayed = JsonSerializer.SerializeToElement(service.Schedule(), JsonSerializerOptions.Web);
            Assert.Equal("monthly", replayed.GetProperty("frequency").GetString());
            Assert.Equal(2, replayed.GetProperty("revision").GetInt64());
            Assert.False(File.Exists(intentFile));
            File.WriteAllText(intentFile, JsonSerializer.Serialize(pending));
            var repeated = JsonSerializer.SerializeToElement(service.Schedule(), JsonSerializerOptions.Web);
            Assert.Equal(replayed.GetRawText(), repeated.GetRawText());
        }
        Assert.Equal(new[] { ("settings.backup.restore", 5), ("backup.plan.recovered", 5) },
            observed.Where(e => e.AppName == "vpn-backup").Select(e => (e.EventCode, e.Severity)));
        Assert.All(observed.Where(e => e.AppName == "vpn-backup"), e => Assert.Equal(pending.OperationId, e.Fields!["requestId"]));
    }

    private sealed class ScheduleClock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset Now = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public void BackupScheduleCatchesUpOnceAfterRestartAndExpiresOnlyScheduledFiles()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        string password = Password();
        store.Setup(Setup(password));
        string cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
        var clock = new ScheduleClock(DateTimeOffset.Parse("2026-01-01T16:00:00Z"));
        var service = new SettingsBackups(store, new(store, IPAddress.Loopback, 8443, null), clock);
        var input = new BackupScheduleInput(true, "daily", "01:00", 1, 1, null, "json", 1, 0);
        service.SaveSchedule(input, "operator", cookie);
        var manual = service.Create("json", "operator", cookie);
        service.RunDue();
        Assert.Single(service.List());
        clock.Now = clock.Now.AddHours(1);
        service.RunDue();
        service = new SettingsBackups(store, new(store, IPAddress.Loopback, 8443, null), clock);
        service.RunDue();
        var original = Assert.Single(service.List(), x => x.Source == "scheduled");
        clock.Now = clock.Now.AddDays(3);
        service.RunDue();
        var items = service.List();
        Assert.Contains(manual, items);
        Assert.DoesNotContain(original, items);
        Assert.Single(items, x => x.Source == "scheduled");
        Assert.False(File.Exists(Path.Combine(store.DataDirectory, "settings-backups", original.Id + ".json")));
        // 2028 年 2 月没有 31 日，上海时区按闰年月末触发。
        var month = input.Settings with { Frequency = "monthly", DayOfMonth = 31, Time = "23:15" };
        Assert.Equal(DateTimeOffset.Parse("2028-02-29T15:15:00Z"),
            BackupScheduleTime.Slot(month, DateTimeOffset.Parse("2028-02-02T05:00:00Z"), before: false));
    }
}
