using System.Security.Cryptography;
using System.Text;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tongyan.Vpn.Api.Service;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public void LocalDeliveryErrorsRecordSeverityAndSafeReasons()
    {
        using var local = new StringWriter();
        foreach (var fault in new Exception[] { new DeliveryFault("SYSLOG_CONNECT_FAILED"),
            new DeliveryFault("SYSLOG_TLS_FAILED"), new IOException("private path"), new DeliveryFault("private target") })
            Tongyan.Vpn.Api.Workers.SyslogWorker.WriteLocalFailure(local, fault);
        var reasons = new[] { "SYSLOG_CONNECT_FAILED", "SYSLOG_TLS_FAILED", "SYSLOG_STORAGE_FAILED", "SYSLOG_WORKER_FAILED" };
        Assert.Equal(reasons.Select(reason => $"vpn-syslog syslog.delivery.failed severity=3 reasonCode={reason}"),
            local.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public async Task OnlyOneApiOwnsEachDataDirectory()
    {
        var path = TemporaryDirectory();
        await using var first = await App(path);
        var prevented = await Assert.ThrowsAsync<InvalidOperationException>(() => App(path));
        Assert.Contains("管理进程锁", prevented.Message);
        await first.StopAsync();
        await using var replacement = await App(path);
        Assert.NotNull(replacement.Services.GetServices<IHostedService>());
    }

    [Fact]
    public async Task WorkerRetainsEventsOnFailureAndKeepsTargetIdentityAcrossChanges()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        var pass = Convert.ToHexString(RandomNumberGenerator.GetBytes(22));
        store.Setup(Setup(pass));
        var admin = store.LoginAdmin("operator", pass, "local")!;
        var outputs = new List<(string Host,string Message)>();
        bool fail = true;
        await using var delivery = new SyslogDelivery(store, s => new TestConnection(bytes =>
        {
            if (fail) throw new DeliveryFault("SYSLOG_WRITE_FAILED");
            outputs.Add((s.Host, Encoding.UTF8.GetString(bytes)));
            return "local-write";
        }));
        var current = store.GetSyslogSettings();
        var a = await delivery.SaveAsync(current with { Enabled = true, Protocol = "tcp", Host = "a.example.test", Port = 514 },
            "operator", admin.Cookie, default);
        var eventId = store.QueueSyslog(new("vpn-session","session.connected",6));
        Assert.NotNull(eventId);
        await Assert.ThrowsAsync<DeliveryFault>(() => delivery.DrainAsync(default));
        Assert.True(store.GetSyslogStatus().ConsecutiveFailures > 0);
        var b = await delivery.SaveAsync(a with { Host = "b.example.test" }, "operator", admin.Cookie, default);
        fail = false;
        while (await delivery.DrainAsync(default) > 0) { }
        Assert.DoesNotContain(outputs, o => o.Host == b.Host && o.Message.Contains(eventId!));
        await delivery.SaveAsync(b with { Host = a.Host }, "operator", admin.Cookie, default);
        while (await delivery.DrainAsync(default) > 0) { }
        Assert.Single(outputs, o => o.Host == a.Host && o.Message.Contains(eventId!));
        Assert.Equal(0, store.GetSyslogStatus().Pending);
        int before = outputs.Count;
        Assert.Equal(0, await delivery.DrainAsync(default));
        Assert.Equal(before, outputs.Count);
    }

    private sealed class TestConnection(Func<byte[],string> write) : ISyslogConnection
    {
        public Task<string> SendAsync(byte[] message, CancellationToken token) => Task.FromResult(write(message));
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task StalledNetworkSendDoesNotHoldBusinessOrAuditTransactions()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        var pass = Password();
        store.Setup(Setup(pass));
        var admin = store.LoginAdmin("operator", pass, "local")!;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var delivery = new SyslogDelivery(store, _ => new PausedConnection(entered, resume));
        await delivery.SaveAsync(store.GetSyslogSettings() with { Enabled = true, Host = "offline.example.test" }, "operator", admin.Cookie, default);
        store.QueueSyslog(new("vpn-syslog", "test.blocked", 5));
        await using var buffer = new BufferedSyslogActivities(a => store.QueueSyslog(a), store.RecordSyslogDrops, writeBatch: store.QueueSyslogBatch);
        store.AttachSyslogPublisher(buffer);
        var drain = Task.Run(() => delivery.DrainAsync(default));
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            // 让传输持续挂起，业务写必须在解除传输前提交，而且本地审计已经可以查询。
            var group = await Task.Run(() => store.SaveGroup(null, Group(), "operator", admin.Cookie)).WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Contains(store.ListAudit().Items, row => row.Action == "group.create" && row.Target == group.Id);
            Assert.False(drain.IsCompleted);
        }
        finally { resume.TrySetResult(); await drain; }
    }

    private sealed class PausedConnection(TaskCompletionSource entered, TaskCompletionSource resume) : ISyslogConnection
    {
        public async Task<string> SendAsync(byte[] message, CancellationToken token)
        {
            entered.TrySetResult();
            await resume.Task.WaitAsync(token);
            return "local-write";
        }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task ConfigurationAndRestoreCompleteWhileOldSendOrCloseHangs(bool restore, bool lateFailure)
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        string password = Password();
        store.Setup(Setup(password));
        string cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
        var old = new HeldTransport(lateFailure);
        var newMessages = new List<string>();
        await using var delivery = new SyslogDelivery(store, s => s.Host == "old.invalid" ? old : new TestConnection(bytes =>
        {
            newMessages.Add(Encoding.UTF8.GetString(bytes));
            return "local-write";
        }));
        var settings = await delivery.SaveAsync(store.GetSyslogSettings() with { Enabled = true, Host = "old.invalid" },
            "operator", cookie, default);
        string oldId = store.QueueSyslog(new("vpn-session", "session.connected", 6))!;
        var next = settings with { Host = "new.invalid", Enabled = restore };
        var data = store.ExportSettingsBackup("operator", cookie, "json") with { Syslog = next };
        var preview = store.PreviewSettingsBackup(data, "operator", cookie);
        var wait = TimeSpan.FromSeconds(5);
        var draining = Task.Run(() => delivery.DrainAsync(default));
        try
        {
            var attempt = await old.Started.Task.WaitAsync(wait);
            if (restore)
            {
                var op = Guid.NewGuid().ToString("N");
                await Task.Run(() => delivery.ChangeConfigurationAsync(() =>
                {
                    store.ImportSettingsBackup(data, "operator", cookie, preview.State, "json", op);
                    return true;
                }, default)).WaitAsync(wait);
                Assert.True(store.WasSettingsBackupRestored(op));
                cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
            }
            else await Task.Run(() => delivery.SaveAsync(next, "operator", cookie, default)).WaitAsync(wait);
            Assert.True(attempt.IsCancellationRequested);
            Assert.False(draining.IsCompleted);
            old.FinishWrite.TrySetResult();
            Assert.Equal(0, await draining.WaitAsync(wait));
            var status = store.GetSyslogStatus();
            Assert.Null(status.LastSuccessUtc);
            Assert.Equal(0, status.ConsecutiveFailures);
            Assert.Equal(1, status.Paused);

            // 模拟旧 RELP 的关闭握手也一直不返回。新设置的提交同样不依赖关闭的结果。
            var closing = delivery.CloseObsoleteConnectionAsync(default);
            await old.Closing.Task.WaitAsync(wait);
            var current = store.GetSyslogSettings();
            await Task.Run(() => delivery.SaveAsync(current with { Enabled = true, Port = 16514 }, "operator", cookie, default)).WaitAsync(wait);
            Assert.False(closing.IsCompleted);
            old.FinishClose.TrySetResult();
            await closing.WaitAsync(wait);
            string freshId = store.QueueSyslog(new("vpn-session", "session.closed", 6))!;
            Assert.Equal(1, await delivery.DrainAsync(default));
            string message = Assert.Single(newMessages);
            Assert.Contains(freshId, message);
            Assert.DoesNotContain(oldId, message);
        }
        finally { old.FinishWrite.TrySetResult(); old.FinishClose.TrySetResult(); }
    }

    // 故意忽略取消，复现内核已接受写入或对端迟到回执；测试控制完成时刻，无真实网络。
    private sealed class HeldTransport(bool lateFailure) : ISyslogConnection
    {
        internal TaskCompletionSource<CancellationToken> Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource FinishWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Closing { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource FinishClose { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async Task<string> SendAsync(byte[] message, CancellationToken token)
        {
            Started.TrySetResult(token);
            await FinishWrite.Task;
            return lateFailure ? throw new DeliveryFault("SYSLOG_WRITE_FAILED") : "local-write";
        }
        public async ValueTask DisposeAsync()
        {
            Closing.TrySetResult();
            await FinishClose.Task;
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ChangingTargetDuringManualTestPreservesTheObservedReceipt(bool honorsCancellation)
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        string password = Password();
        store.Setup(Setup(password));
        string cookie = store.LoginAdmin("operator", password, "local")!.Cookie;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var late = new HeldTransport(false);
        await using var delivery = new SyslogDelivery(store, _ => honorsCancellation ? new PausedConnection(started, resume) : late);
        var settings = await delivery.SaveAsync(store.GetSyslogSettings() with { Enabled = true, Host = "old.invalid" }, "operator", cookie, default);
        var wait = TimeSpan.FromSeconds(5);
        var test = Task.Run(() => delivery.TestAsync(settings.Revision, "operator", cookie, default));
        try
        {
            await (honorsCancellation ? started.Task : (Task)late.Started.Task).WaitAsync(wait);
            await delivery.SaveAsync(settings with { Host = "new.invalid" }, "operator", cookie, default).WaitAsync(wait);
            late.FinishWrite.TrySetResult();
            var reply = await test.WaitAsync(wait);
            Assert.Equal(!honorsCancellation, reply.Success);
            Assert.Equal(honorsCancellation ? "SYSLOG_REVISION_CONFLICT" : "OK", reply.Code);
            var receipt = JsonSerializer.SerializeToElement(reply.Data, JsonSerializerOptions.Web);
            Assert.Equal(honorsCancellation ? "unconfirmed" : "local-write", receipt.GetProperty("stage").GetString());
            string id = receipt.GetProperty("eventId").GetString()!;
            Assert.Contains(store.ListAudit().Items, a => a.Action == "syslog.test.result" && a.Target.StartsWith(id));
            var status = store.GetSyslogStatus();
            Assert.Null(status.LastErrorCode);
            Assert.Null(status.LastSuccessUtc);
        }
        finally { resume.TrySetResult(); late.FinishWrite.TrySetResult(); late.FinishClose.TrySetResult(); }
    }

    [Theory]
    [InlineData(false, "SYSLOG_WRITE_FAILED", "unconfirmed")]
    [InlineData(true, "SYSLOG_TEST_RECORD_FAILED", "local-write")]
    public async Task ManualTestFailureReturnsReceiptForExactlyOneAttempt(bool rejectResultAudit, string code, string stage)
    {
        var path = TemporaryDirectory();
        var store = new VpnStore(path);
        var writes = new List<string>();
        var fake = new SyslogDelivery(store, _ => new TestConnection(bytes =>
        {
            writes.Add(Encoding.UTF8.GetString(bytes));
            return rejectResultAudit ? "local-write" : throw new DeliveryFault("SYSLOG_WRITE_FAILED");
        }));
        await using var app = await App(path, b => b.Host.ConfigureContainer<IServiceCollection>((_, services) => services.AddSingleton(fake)));
        // 在启用合成目标前先确认替身已接入，并关闭正常排队发送器；整个测试只使用内存传输。
        Assert.Same(fake, app.Services.GetRequiredService<SyslogDelivery>());
        await app.Services.GetServices<IHostedService>().OfType<Tongyan.Vpn.Api.Workers.SyslogWorker>().Single().StopAsync(default);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        client.DefaultRequestHeaders.Add("X-CSRF-Token", await SignInSyslogAdministrator(client, password));
        var settings = await Data(await client.PutAsJsonAsync(SyslogPath, new SyslogSettings(true, "tcp", "synthetic.invalid", 514, false, 1)));
        if (rejectResultAudit)
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(path, "vpn.sqlite3") }.ToString());
            db.Open();
            using var command = db.CreateCommand();
            command.CommandText = "CREATE TRIGGER unavailable_result BEFORE INSERT ON audit WHEN NEW.action='syslog.test.result' BEGIN SELECT RAISE(ABORT,'synthetic'); END;";
            command.ExecuteNonQuery();
        }
        using var response = await client.PostAsJsonAsync(SyslogPath + "/test", new SyslogTestRequest(settings.GetProperty("revision").GetInt32()));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(result.GetProperty("success").GetBoolean());
        Assert.Equal(code, result.GetProperty("code").GetString());
        var receipt = result.GetProperty("data");
        Assert.Equal(3, receipt.EnumerateObject().Count());
        var id = receipt.GetProperty("eventId").GetString()!;
        Assert.True(long.TryParse(id, out _));
        Assert.Equal(stage, receipt.GetProperty("stage").GetString());
        Assert.Equal(TimeSpan.Zero, receipt.GetProperty("occurredAt").GetDateTimeOffset().Offset);
        Assert.Contains(id, Assert.Single(writes));
        Assert.Contains(store.ListAudit().Items, x => x.Action == "syslog.test.request" && x.Target == id);
    }
}
