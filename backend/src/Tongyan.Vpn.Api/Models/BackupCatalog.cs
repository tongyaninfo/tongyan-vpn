using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Models;

internal sealed record BackupItem(string Id, string Format, string Source, DateTimeOffset CreatedAt, long SizeBytes, string Sha256)
{
    public string FileName => $"tongyan-vpn-{CreatedAt.UtcDateTime:yyyyMMddTHHmmssZ}-{Id}{(Format == "sqlite" ? ".sqlite3" : ".json")}";
    // 在发布时记录实际格式版本，后续引入新格式时仍能正确标注已有文件。
    public int Version { get; init; } = SettingsBackupFile.FormatVersion;
}
internal sealed record BackupScheduleInput(bool Enabled, string Frequency, string Time, int DayOfWeek, int DayOfMonth,
    string? OnceDate, string Format, int RetentionDays, long Revision)
{
    internal SettingsBackupSchedule Settings => new(Enabled, Frequency, Time, DayOfWeek, DayOfMonth, OnceDate, Format, RetentionDays);
}
internal sealed record BackupCatalog(BackupItem[] Items, SettingsBackupSchedule Schedule, long Revision,
    DateTimeOffset ChangedAt, DateTimeOffset? LastSlot, DateTimeOffset? LastRunAt, string? LastError)
{
    internal static BackupCatalog Empty => new([], SettingsBackupSchedule.Default, 0, DateTimeOffset.UnixEpoch, null, null, null);
    public string? AppliedRestoreId { get; init; }
    public BackupItem[] Removing { get; init; } = [];
}
internal sealed record PendingScheduleRestore(string OperationId, SettingsBackupSchedule Schedule, DateTimeOffset RequestedAt);
internal sealed record BackupCreateRequest(string Format);
internal sealed record BackupRestoreRequest(string Sha256, string TargetRevision, bool Confirmed);
