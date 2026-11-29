using System.Globalization;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>首个异常立即发布；每个时间窗口只汇总实际重复事件，查询和时钟本身不产生日志。</summary>
internal sealed class ApiActivityLog(BufferedSyslogActivities events, TimeProvider? timeProvider = null)
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    private readonly object gate = new();
    // Module、Code 来自本程序固定事件目录，Category 只能是宿主或 Kestrel。外部输入和框架事件号不作为键。
    private readonly record struct Key(string Module, string Code, int Severity, string? Category = null);
    private static readonly Key AuditFailure = new("vpn-storage", "audit.write.failed", 3);
    private readonly Dictionary<Key, Window> warnings = [];
    private readonly HashSet<(string Module, string Name)> unavailable = [];
    private bool auditFailed, auditAlerted;
    private int persistentEvidence;
    private long firstEvidence, lastEvidence;

    private sealed class Window(long timestamp, DateTimeOffset occurred)
    {
        internal long Timestamp { get; } = timestamp;
        internal DateTimeOffset Started { get; } = occurred;
        internal long Repeats;
        internal int? SampleEvent;
        internal bool MixedEvents;
    }

    internal void Warning(string module, string code, int severity = 4)
    {
        lock (gate) Record(new(module, code, severity), null);
    }

    internal void FrameworkWarning(string category, LogLevel level, int eventNumber)
    {
        var (code, severity) = level switch
        {
            LogLevel.Critical => ("framework.critical", 2),
            LogLevel.Error => ("framework.error", 3),
            _ => ("framework.warning", 4)
        };
        lock (gate) Record(new("vpn-api", code, severity, category), eventNumber);
    }

    private void Record(Key key, int? eventNumber)
    {
        var now = clock.GetTimestamp();
        if (warnings.TryGetValue(key, out var window))
        {
            if (clock.GetElapsedTime(window.Timestamp, now) < Interval)
            {
                if (window.Repeats++ == 0) window.SampleEvent = eventNumber;
                else if (window.SampleEvent != eventNumber) window.MixedEvents = true;
                return;
            }
            EmitRepeats(key, window);
        }
        var occurred = clock.GetUtcNow();
        warnings[key] = new Window(now, occurred);
        Emit(key, occurred, 1, eventNumber, false);
    }

    internal void Flush(bool force = false)
    {
        lock (gate)
        {
            var now = clock.GetTimestamp();
            foreach (var (key, window) in warnings)
            {
                if (!force && clock.GetElapsedTime(window.Timestamp, now) < Interval) continue;
                EmitRepeats(key, window);
                // .NET 的 Dictionary 允许在活动枚举期间 Remove，无须为每次健康检查复制整个字典。
                warnings.Remove(key);
            }
        }
    }

    private void EmitRepeats(Key key, Window window)
    {
        // 即使延迟到新配置生效后提交，也保留旧窗口的起始活动时间，避免向新目标发送旧活动。
        if (window.Repeats > 0) Emit(key, window.Started, window.Repeats, window.SampleEvent, window.MixedEvents);
    }

    private void Emit(Key key, DateTimeOffset occurred, long count, int? eventNumber, bool mixed)
    {
        var fields = new Dictionary<string,string> { ["count"] = count.ToString(CultureInfo.InvariantCulture) };
        if (key.Category != null) fields["category"] = key.Category;
        if (eventNumber.HasValue) fields["eventNumber"] = eventNumber.Value.ToString(CultureInfo.InvariantCulture);
        if (mixed) fields["scope"] = "mixed-event-numbers-first-sample";
        events.Publish(new SyslogActivity(key.Module, key.Code, key.Severity, fields) { OccurredAt = occurred });
    }

    internal void Availability(string module, string name, bool failed)
    {
        lock (gate)
        {
            if (!(failed ? unavailable.Add((module, name)) : unavailable.Remove((module, name)))) return;
            events.Publish(new SyslogActivity(module, name + (failed ? ".failed" : ".recovered"), failed ? 3 : 5)
                { OccurredAt = clock.GetUtcNow() });
        }
    }

    // 调用方须已确认可靠审计写入失败。普通读取、业务校验和其他写入错误均不能证明审计被阻断。
    internal void AuditWriteFailed(int sqliteErrorCode)
    {
        lock (gate)
        {
            auditFailed = true;
            Record(AuditFailure, null);
            if (auditAlerted) return;
            if (sqliteErrorCode is not (8 or 13)) // READONLY / FULL；单次或持续 BUSY/LOCKED 均不推断整体不可写。
            {
                persistentEvidence = 0;
                return;
            }
            long now = clock.GetTimestamp();
            if (persistentEvidence == 0 || clock.GetElapsedTime(lastEvidence, now) > Interval)
            {
                firstEvidence = now;
                persistentEvidence = 0;
            }
            lastEvidence = now;
            persistentEvidence = Math.Min(3, persistentEvidence + 1);
            if (persistentEvidence < 3 || clock.GetElapsedTime(firstEvidence, now) < Interval) return;
            auditAlerted = true;
            events.Publish(new SyslogActivity("vpn-storage", "audit.write.blocked", 1) { OccurredAt = clock.GetUtcNow() });
        }
    }

    // 只有实际审计事务提交才确认恢复，成功读取数据库或操作返回预期拒绝不解除告警。
    internal void AuditWriteSucceeded()
    {
        lock (gate)
        {
            if (!auditFailed) return;
            if (warnings.Remove(AuditFailure, out var window)) EmitRepeats(AuditFailure, window);
            auditFailed = auditAlerted = false;
            persistentEvidence = 0;
            events.Publish(new SyslogActivity("vpn-storage", "audit.write.recovered", 5) { OccurredAt = clock.GetUtcNow() });
        }
    }
}

/// <summary>只取框架的固定分类和数值事件号，不展开事件名、模板、状态、异常或类别后缀。</summary>
internal sealed class SyslogFrameworkProvider(ApiActivityLog activity) : ILoggerProvider
{
    public ILogger CreateLogger(string categoryName) => new FrameworkLogger(categoryName, activity);
    public void Dispose() { }

    private sealed class FrameworkLogger(string name, ApiActivityLog activity) : ILogger
    {
        private const string Kestrel = "Microsoft.AspNetCore.Server.Kestrel";
        private readonly string? category = name == Kestrel || name.StartsWith(Kestrel + ".", StringComparison.Ordinal)
            ? "kestrel" : name == "Microsoft.Extensions.Hosting.Internal.Host" ? "hosting" : null;

        public bool IsEnabled(LogLevel level) => category != null && level is >= LogLevel.Warning and <= LogLevel.Critical;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? exception, Func<TState,Exception?,string> formatter)
        {
            if (category != null && IsEnabled(level)) activity.FrameworkWarning(category, level, id.Id);
        }
    }
}
