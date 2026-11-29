using System.Globalization;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Common;

internal static class BackupScheduleTime
{
    private static readonly TimeZoneInfo Zone = TimeZoneInfo.FindSystemTimeZoneById("Asia/Shanghai");
    internal static void Check(SettingsBackupSchedule? plan)
    {
        if (plan is null || plan.Frequency is not ("once" or "daily" or "weekly" or "monthly") ||
            plan.Format is not ("json" or "sqlite") || plan.DayOfWeek is < 0 or > 6 || plan.DayOfMonth is < 1 or > 31 ||
            plan.RetentionDays is < 0 or > 3650 || !TimeOnly.TryParseExact(plan.Time, "HH:mm", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out _) ||
            plan.OnceDate != null && !DateOnly.TryParseExact(plan.OnceDate, "yyyy-MM-dd", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out _) || plan is { Frequency: "once", Enabled: true, OnceDate: null })
            throw StoreFault.Invalid("备份计划的周期、时间、格式或保留天数无效。");
    }

    // before=true 取最近的到期时间，服务停机多日时只补最近一次。每月超出当月天数时取月末。
    internal static DateTimeOffset? Slot(SettingsBackupSchedule plan, DateTimeOffset reference, bool before)
    {
        if (!plan.Enabled) return null;
        var local = TimeZoneInfo.ConvertTime(reference, Zone);
        var date = DateOnly.FromDateTime(local.DateTime);
        var time = TimeOnly.ParseExact(plan.Time, "HH:mm", CultureInfo.InvariantCulture);
        if (plan.Frequency == "once") date = DateOnly.ParseExact(plan.OnceDate!, "yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (plan.Frequency == "weekly")
            date = date.AddDays(-((int)date.DayOfWeek - plan.DayOfWeek + 7) % 7);
        DateOnly MonthDay(DateOnly d) => new(d.Year, d.Month, Math.Min(plan.DayOfMonth, DateTime.DaysInMonth(d.Year, d.Month)));
        if (plan.Frequency == "monthly") date = MonthDay(date);
        DateTimeOffset At(DateOnly d) => TimeZoneInfo.ConvertTimeToUtc(d.ToDateTime(time), Zone);
        var result = At(date);
        if (before ? result <= reference : result > reference) return result;
        int direction = before ? -1 : 1;
        return plan.Frequency switch
        {
            "daily" => At(date.AddDays(direction)),
            "weekly" => At(date.AddDays(direction * 7)),
            "monthly" => At(MonthDay(date.AddMonths(direction))),
            _ => null
        };
    }
}
