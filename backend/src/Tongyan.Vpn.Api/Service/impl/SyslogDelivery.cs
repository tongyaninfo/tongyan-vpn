using System.Globalization;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>配置与发送分别串行化。配置提交只撤销旧发送许可，不等待传输或关闭连接。</summary>
internal sealed class SyslogDelivery(VpnStore store, Func<SyslogSettings, ISyslogConnection> connect) : IAsyncDisposable
{
    private readonly SemaphoreSlim sendGate = new(1);
    private readonly SemaphoreSlim configurationGate = new(1);
    private CancellationTokenSource? activeWrite;
    private SyslogSettings? activeSettings;
    private Task cancellationCallbacks = Task.CompletedTask;
    private readonly YiteIdService ids = new(1);
    private ISyslogConnection? connection;
    private SyslogSettings? connectedSettings;
    private long nextTest;
    private long truncated;

    internal async Task<T> ChangeConfigurationAsync<T>(Func<T> change, CancellationToken token)
    {
        await configurationGate.WaitAsync(token);
        try { return change(); }
        finally
        {
            try
            {
                // 恢复可能已提交业务库、随后写本机清单失败。按实际配置判断，不用 HTTP 结果推断修订。
                if (activeWrite is { IsCancellationRequested: false } && !ActiveSettingsStillCurrent())
                    cancellationCallbacks = activeWrite.CancelAsync();
            }
            finally { configurationGate.Release(); }
        }
    }

    private bool ActiveSettingsStillCurrent()
    {
        try { return activeSettings == store.GetSyslogSettings(); }
        catch (Exception ex) when (ex is IOException or SqliteException or InvalidDataException or UnauthorizedAccessException)
        {
            // 无法确认当前修订时撤销在途许可，保留已提交的业务结果。
            return false;
        }
    }

    internal Task<SyslogSettings> SaveAsync(SyslogSettings input, string actor, string cookie, CancellationToken token) =>
        ChangeConfigurationAsync(() => store.SaveSyslogSettings(input, actor, cookie), token);

    internal async Task<ApiResult<object>> TestAsync(int revision, string actor, string cookie, CancellationToken token)
    {
        if (!await sendGate.WaitAsync(TimeSpan.FromSeconds(6), token)) throw Busy();
        try
        {
            var settings = store.GetSyslogSettings();
            if (settings.Revision != revision) throw StoreFault.Conflict("配置已变更，请刷新。");
            if (!settings.Enabled) throw new StoreFault(409, "SYSLOG_DISABLED", "请先保存并启用目标。");
            if (Environment.TickCount64 < nextTest) throw Busy();
            var activity = new SyslogActivity("vpn-syslog", "syslog.test", 5);
            var item = new SyslogEnvelope(ids.NewId().ToString(CultureInfo.InvariantCulture), activity.OccurredAt,
                Environment.MachineName, Environment.ProcessId, activity);
            // 先在事务中复核管理员和记录意图。测试仅执行一次，不把请求副本送入自动重试队列。
            store.RecordAudit(actor, "syslog.test.request", item.EventId, cookie);
            nextTest = Environment.TickCount64 + 5000;
            string stage = "unconfirmed";
            string? errorCode = null;
            try { stage = await WriteAsync(settings, item, CancellationToken.None); }
            catch (DeliveryFault ex) { errorCode = ex.Code; }
            var receipt = new { item.EventId, occurredAt = item.OccurredUtc, stage };
            try
            {
                store.RecordAudit(actor, "syslog.test.result", item.EventId + " " + (errorCode ?? stage));
                if (errorCode == null) store.RecordSyslogTestSuccess(settings, stage);
                else store.RecordSyslogTestFailure(settings, errorCode);
            }
            catch (Exception ex) when (ex is SqliteException or IOException or InvalidDataException or UnauthorizedAccessException)
            {
                // 已执行一次发送；即使存储随后故障也须保留原编号和已知阶段，不能让调用方误以为可以安全重发。
                return new(false, "SYSLOG_TEST_RECORD_FAILED", "测试结果未能完整保存，请按事件编号核对。", receipt);
            }
            if (errorCode != null) return new(false, errorCode, "测试发送失败，请按事件编号核对。", receipt);
            return new(true, "OK", "", new { item.EventId, stage, occurredAt = item.OccurredUtc, hostname = SyslogMessage.Hostname(item.MachineName),
                appName = activity.AppName, activity.EventCode, activity.Severity });
        }
        finally { sendGate.Release(); }
    }

    internal object Status()
    {
        var s = store.GetSyslogStatus();
        return new { s.Enabled, state = !s.Enabled ? "disabled" : s.ConsecutiveFailures > 0 ? "backoff" :
                s.LastSuccessUtc.HasValue ? "active" : "idle",
            s.LastStage, lastSuccessAt = s.LastSuccessUtc, s.LastErrorCode, s.Pending, s.Paused, oldestAt = s.OldestUtc,
            failed = s.ConsecutiveFailures, s.Retries, dropped = s.Dropped.Sum(), droppedBySeverity = s.Dropped,
            truncated = Interlocked.Read(ref truncated) };
    }

    internal async Task<int> DrainAsync(CancellationToken token)
    {
        var settings = store.GetSyslogSettings();
        if (!settings.Enabled) return 0;
        var batch = store.ReadSyslogBatch(settings);
        int sent = 0;
        foreach (var item in batch)
        {
            await sendGate.WaitAsync(token);
            try
            {
                string stage;
                store.BeginSyslogAttempt(settings, item);
                try { stage = await WriteAsync(settings, item, token); }
                catch (DeliveryFault ex)
                {
                    if (ex.Code == "SYSLOG_REVISION_CONFLICT" || store.GetSyslogSettings() != settings) break;
                    store.FailSyslog(settings, item, ex.Code);
                    throw;
                }
                // 写出后即使旧传输忽略了取消，也只允许匹配当前修订和目的地的事务记账。
                if (!store.CompleteSyslog(settings, item, stage)) break;
                sent++;
            }
            finally { sendGate.Release(); }
        }
        return sent;
    }

    private async Task<string> WriteAsync(SyslogSettings settings, SyslogEnvelope item, CancellationToken token)
    {
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
        await configurationGate.WaitAsync(token);
        try
        {
            if (store.GetSyslogSettings() != settings) throw new DeliveryFault("SYSLOG_REVISION_CONFLICT");
            activeWrite = attempt;
            activeSettings = settings;
        }
        finally { configurationGate.Release(); }
        try
        {
            if (connectedSettings != settings || connection == null)
            {
                await CloseAsync();
                attempt.Token.ThrowIfCancellationRequested();
                connection = connect(settings);
                connectedSettings = settings;
            }
            var bytes = SyslogMessage.Format(item, settings.Protocol == "udp" ? 1200 : 8192, out bool shortened);
            if (shortened) Interlocked.Increment(ref truncated);
            attempt.Token.ThrowIfCancellationRequested();
            return await connection.SendAsync(bytes, attempt.Token);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested && attempt.IsCancellationRequested)
        {
            throw new DeliveryFault("SYSLOG_REVISION_CONFLICT");
        }
        finally
        {
            await configurationGate.WaitAsync();
            Task callbacks;
            try
            {
                activeWrite = null;
                activeSettings = null;
                callbacks = cancellationCallbacks;
                cancellationCallbacks = Task.CompletedTask;
            }
            finally { configurationGate.Release(); }
            // 等待取消回调的只有发送器，业务请求无需等套接字响应，CTS 会在回调结束后释放。
            await callbacks;
        }
    }

    // 后台在发现修订变更时回收空闲连接；活动连接的发送和关闭均只由网络侧持锁。
    internal async Task CloseObsoleteConnectionAsync(CancellationToken token)
    {
        await sendGate.WaitAsync(token);
        try
        {
            if (connectedSettings != null && connectedSettings != store.GetSyslogSettings()) await CloseAsync();
        }
        finally { sendGate.Release(); }
    }

    private async Task CloseAsync()
    {
        var obsolete = connection;
        connection = null;
        connectedSettings = null;
        if (obsolete != null) await obsolete.DisposeAsync();
    }

    private static StoreFault Busy() => new(429, "SYSLOG_BUSY", "测试正在进行或过于频繁，请稍后再试。");

    public async ValueTask DisposeAsync()
    {
        await sendGate.WaitAsync();
        try { await CloseAsync(); }
        finally { sendGate.Release(); }
    }
}
