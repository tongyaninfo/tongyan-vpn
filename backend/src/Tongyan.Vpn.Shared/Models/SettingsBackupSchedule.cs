namespace Tongyan.Vpn.Shared.Models;

// 上海时区的计划配置随备份跨机迁移，执行游标、文件清单和本机修订号由目标实例维护。
public sealed record SettingsBackupSchedule(bool Enabled, string Frequency, string Time, int DayOfWeek,
    int DayOfMonth, string? OnceDate, string Format, int RetentionDays)
{
    public static SettingsBackupSchedule Default { get; } = new(false, "daily", "02:00", 1, 1, null, "json", 30);
}
