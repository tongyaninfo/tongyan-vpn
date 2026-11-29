using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Models;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed class SettingsBackups(VpnStore store, ManagementListenerSettings managementListener, TimeProvider clock)
{
    private readonly object gate = new();
    private readonly string directory = Path.Combine(store.DataDirectory, "settings-backups");
    private bool directoryReconciled;
    private bool cleanupDeferred;
    private string? pendingRestoreId;
    private bool restoreDelayed;
    private const string CatalogFile = "catalog.json";
    private const string PendingFile = "restore.pending";
    private const string PortConflict = "备份中的 VPN 端口与本站管理服务端口冲突。";

    private void EnsureDirectory()
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(directory);
        else Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0 ||
            !OperatingSystem.IsWindows() && (File.GetUnixFileMode(directory) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
            UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new IOException("备份目录权限不符合要求。");
    }

    private string Local(string name)
    {
        string path = Path.Combine(directory, name);
        if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("备份文件无效。");
        return path;
    }
    private static void CheckFormat(string format)
    {
        if (format is not ("json" or "sqlite")) throw StoreFault.Invalid("请选择 JSON 或 SQLite 格式。");
    }
    private static string Extension(string format) => format == "json" ? ".json" : ".sqlite3";
    private string ItemPath(BackupItem item)
    {
        if (!Guid.TryParseExact(item.Id, "N", out _)) throw new InvalidDataException("备份编号无效。");
        CheckFormat(item.Format);
        return Local(item.Id + Extension(item.Format));
    }
    private static FileStream CreatePrivate(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }
    private void Save<T>(string name, T value)
    {
        string temp = Local(Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = CreatePrivate(temp))
            {
                JsonSerializer.Serialize(stream, value);
                stream.Flush(true);
            }
            File.Move(temp, Local(name), true);
        }
        finally { File.Delete(temp); }
    }
    private T Read<T>(string path) where T : class
    {
        using var stream = File.OpenRead(path);
        return JsonSerializer.Deserialize<T>(stream) ?? throw new InvalidDataException("备份清单无效。");
    }
    private BackupCatalog Load()
    {
        EnsureDirectory();
        var path = Local(CatalogFile);
        var catalog = File.Exists(path) ? Read<BackupCatalog>(path) : BackupCatalog.Empty;
        var pending = Local(PendingFile);
        if (File.Exists(pending))
        {
            // 恢复事务同时写入唯一审计编号。进程若在提交到同步本机计划之间退出，下次据此完成计划切换。
            var operation = Read<PendingScheduleRestore>(pending);
            if (store.WasSettingsBackupRestored(operation.OperationId) && catalog.AppliedRestoreId != operation.OperationId)
            {
                catalog = ChangePlan(catalog, operation.Schedule, operation.RequestedAt) with { AppliedRestoreId = operation.OperationId };
                Save(CatalogFile, catalog);
                // 启动后重放已提交的意图时，目录里的应用编号保证同一恢复只报告一次追平。
                if (pendingRestoreId == null) PublishPlanRecovered(operation.OperationId);
            }
            File.Delete(pending);
        }
        if (pendingRestoreId != null && catalog.AppliedRestoreId == pendingRestoreId)
        {
            if (restoreDelayed) PublishPlanRecovered(pendingRestoreId);
            pendingRestoreId = null;
            restoreDelayed = false;
        }
        catalog = FinishRemoval(catalog);
        if (!directoryReconciled)
        {
            // 仅回收本服务专用目录中、上次崩溃遗留且未发布的工作文件，避开计划和管理元数据。
            var published = catalog.Items.Select(ItemPath).ToHashSet(StringComparer.Ordinal);
            foreach (var candidate in Directory.EnumerateFiles(directory))
            {
                if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(candidate), "N", out _) &&
                    Path.GetExtension(candidate) is ".json" or ".sqlite3" or ".tmp" or ".upload" &&
                    !published.Contains(candidate))
                    File.Delete(Local(Path.GetFileName(candidate)));
            }
            directoryReconciled = true;
        }
        return catalog;
    }
    private void PublishPlanRecovered(string operationId) => store.PublishActivity(new("vpn-backup", "backup.plan.recovered", 5,
        new Dictionary<string,string> { ["requestId"] = operationId }));
    private static BackupCatalog ChangePlan(BackupCatalog current, SettingsBackupSchedule plan, DateTimeOffset now) =>
        current with { Schedule = plan, Revision = checked(current.Revision + 1), ChangedAt = now, LastSlot = null,
            LastRunAt = null, LastError = null };
    private static BackupItem Find(BackupCatalog catalog, string id) =>
        catalog.Items.FirstOrDefault(x => x.Id == id) ?? throw StoreFault.Missing();
    internal BackupItem[] List()
    {
        lock (gate) return Load().Items.OrderByDescending(x => x.CreatedAt).ToArray();
    }
    internal object Schedule()
    {
        lock (gate) return ScheduleView(Load());
    }
    private object ScheduleView(BackupCatalog catalog)
    {
        var s = catalog.Schedule;
        var now = clock.GetUtcNow();
        var due = Due(catalog, now);
        return new { catalog.Revision, s.Enabled, s.Frequency, s.Time, s.DayOfWeek, s.DayOfMonth, s.OnceDate,
            s.Format, s.RetentionDays, catalog.LastRunAt, catalog.LastError,
            NextRunAt = due ?? BackupScheduleTime.Slot(s, now, before: false) };
    }
    internal object SaveSchedule(BackupScheduleInput input, string actor, string cookie)
    {
        lock (gate)
        {
            var catalog = Load();
            if (input.Revision != catalog.Revision) throw StoreFault.Conflict("备份计划已变更，请刷新。");
            var plan = input.Settings;
            BackupScheduleTime.Check(plan);
            var now = clock.GetUtcNow();
            if (plan is { Enabled: true, Frequency: "once" } && BackupScheduleTime.Slot(plan, now, before: false) == null)
                throw StoreFault.Invalid("一次性备份须选择未来的日期时间。");
            var next = ChangePlan(catalog, plan, now);
            store.RecordAudit(actor, "backup.schedule.authorize",
                $"revision={next.Revision} enabled={plan.Enabled} frequency={plan.Frequency} time={plan.Time} " +
                $"dayOfWeek={plan.DayOfWeek} dayOfMonth={plan.DayOfMonth} onceDate={plan.OnceDate} " +
                $"format={plan.Format} retentionDays={plan.RetentionDays}", cookie);
            Save(CatalogFile, next);
            store.PublishActivity(new("vpn-backup", "backup.schedule.changed", 5,
                new Dictionary<string,string> { ["revision"] = next.Revision.ToString(CultureInfo.InvariantCulture) }));
            return ScheduleView(next);
        }
    }
    internal BackupItem Create(string format, string actor, string cookie)
    {
        CheckFormat(format);
        lock (gate)
        {
            var catalog = Load();
            var data = store.ExportSettingsBackup(actor, cookie, format);
            var item = Write(catalog, data, format, "manual");
            Publish(catalog, item, actor, cookie);
            return item;
        }
    }
    private BackupItem Write(BackupCatalog catalog, SettingsBackupData data, string format, string source)
    {
        string id = Guid.NewGuid().ToString("N");
        string path = Local(id + Extension(format));
        try
        {
            SettingsBackupFile.Write(path, format, data with { Schedule = catalog.Schedule });
            return Describe(id, format, source, path);
        }
        catch { File.Delete(path); throw; }
    }
    private BackupItem Describe(string id, string format, string source, string path)
    {
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        using var input = File.OpenRead(path);
        return new(id, format, source, clock.GetUtcNow(), input.Length, Convert.ToHexStringLower(SHA256.HashData(input)));
    }
    private void Publish(BackupCatalog catalog, BackupItem item, string actor, string? cookie)
    {
        try
        {
            store.RecordAudit(actor, "backup.publish.authorize", $"{item.Id} source={item.Source} format={item.Format}", cookie);
            Save(CatalogFile, catalog with { Items = [..catalog.Items, item] });
        }
        catch { File.Delete(ItemPath(item)); throw; }
        // 只有目录已原子替换后，接收端才能把这条事件作为文件发布完成的依据。
        var (code, severity) = item.Source switch
        {
            "scheduled" => ("backup.scheduled", 6),
            "upload" => ("backup.imported", 5),
            "beforeRestore" => ("backup.protected", 5),
            _ => ("backup.published", 5)
        };
        store.PublishActivity(new("vpn-backup", code, severity, new Dictionary<string,string> { ["objectId"] = item.Id }));
    }

    internal async Task<BackupItem> UploadAsync(string format, Stream body, string actor, string cookie, CancellationToken ct)
    {
        CheckFormat(format);
        lock (gate) Load();
        string id = Guid.NewGuid().ToString("N");
        string path = Local(id + ".upload");
        try
        {
            await using (var output = CreatePrivate(path))
            {
                byte[] buffer = new byte[81920];
                int read;
                while ((read = await body.ReadAsync(buffer, ct)) != 0)
                {
                    if (output.Position + read > SettingsBackupFile.MaxBytes) throw TooLarge();
                    await output.WriteAsync(buffer.AsMemory(0, read), ct);
                }
                output.Flush(true);
            }
            lock (gate)
            {
                var catalog = Load();
                var data = SettingsBackupFile.Read(path, format);
                CheckData(data);
                store.PreviewSettingsBackup(data, actor, cookie);
                var item = Describe(id, format, "upload", path);
                File.Move(path, ItemPath(item));
                Publish(catalog, item, actor, cookie);
                return item;
            }
        }
        catch { File.Delete(path); throw; }
    }
    internal static StoreFault TooLarge() => new(413, "BACKUP_TOO_LARGE", "备份文件不能超过 64 MiB。");
    private void CheckData(SettingsBackupData data)
    {
        BackupScheduleTime.Check(data.Schedule);
        managementListener.ValidateVpnPort(data.VpnPort, PortConflict);
    }
    private FileStream OpenItem(BackupItem item)
    {
        var path = ItemPath(item);
        if (!File.Exists(path)) throw StoreFault.Conflict("备份文件已缺失，请重新上传或创建。");
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (stream.Length != item.SizeBytes || stream.Length > SettingsBackupFile.MaxBytes)
        {
            stream.Dispose();
            throw StoreFault.Conflict("备份内容已变更，请重新上传或创建。");
        }
        return stream;
    }
    private static void VerifyDigest(Stream stream, BackupItem item)
    {
        if (Convert.ToHexStringLower(SHA256.HashData(stream)) != item.Sha256)
            throw StoreFault.Conflict("备份内容已变更，请重新上传或创建。");
    }
    internal (Stream Content, string Name) Download(string id, string actor, string cookie)
    {
        lock (gate)
        {
            var item = Find(Load(), id);
            var stream = OpenItem(item);
            try
            {
                VerifyDigest(stream, item);
                stream.Position = 0;
                store.RecordAudit(actor, "backup.download", item.Id, cookie,
                    new Dictionary<string,string> { ["objectId"] = item.Id });
                return (stream, item.FileName);
            }
            catch { stream.Dispose(); throw; }
        }
    }
    private SettingsBackupData Decode(BackupItem item)
    {
        // 解码器按路径打开 SQLite。用私有临时文件固定预检和应用所见的字节，避免路径更换引入第二份输入。
        var copy = Local(Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var input = OpenItem(item))
            using (var output = CreatePrivate(copy)) input.CopyTo(output);
            using (var snapshot = File.OpenRead(copy))
                VerifyDigest(snapshot, item);
            var data = SettingsBackupFile.Read(copy, item.Format);
            CheckData(data);
            return data;
        }
        finally { File.Delete(copy); }
    }
    internal object Preview(string id, string actor, string cookie)
    {
        lock (gate)
        {
            var catalog = Load();
            var item = Find(catalog, id);
            var data = Decode(item);
            var preview = store.PreviewSettingsBackup(data, actor, cookie);
            return new { item.Sha256, TargetRevision = $"{catalog.Revision}:{preview.State}", preview.MissingClientFiles,
                UserCount = data.Users.Length, GroupCount = data.Groups.Length, data.Title, data.VpnPort, item.Format };
        }
    }
    internal (int PreviousPort, int RestoredPort) Restore(string id, BackupRestoreRequest input, string actor, string cookie)
    {
        if (!input.Confirmed) throw StoreFault.Invalid("请确认恢复设置并重新登录。");
        lock (gate)
        {
            var catalog = Load();
            var item = Find(catalog, id);
            if (input.Sha256 != item.Sha256) throw StoreFault.Conflict("备份已变更，请重新预检。");
            var data = Decode(item);
            // 预检和恢复各自校验。保护快照和数据库提交期间，管理 HTTPS 端口不能被改到恢复目标端口。
            var (previousPort, operationId) = managementListener.WithVpnPort(data.VpnPort, () =>
            {
                var preview = store.PreviewSettingsBackup(data, actor, cookie);
                if (input.TargetRevision != $"{catalog.Revision}:{preview.State}") throw StoreFault.Conflict("目标设置已变更，请重新预检。");
                var previous = store.ExportSettingsBackup(actor, cookie, "sqlite");
                var protect = Write(catalog, previous, "sqlite", "beforeRestore");
                Publish(catalog, protect, actor, cookie);
                var op = new PendingScheduleRestore(Guid.NewGuid().ToString("N"), data.Schedule, clock.GetUtcNow());
                Save(PendingFile, op);
                store.ImportSettingsBackup(data, actor, cookie, preview.State, item.Format, op.OperationId);
                return (previous.VpnPort, op.OperationId);
            }, PortConflict);
            // 此时数据库有可靠提交回执。后续本机计划同步失败只能报告待处理，不能再报告恢复事务失败。
            pendingRestoreId = operationId;
            try { Load(); }
            catch (Exception ex) when (pendingRestoreId != null && ex is not OutOfMemoryException)
            {
                restoreDelayed = true;
                store.PublishActivity(new("vpn-backup", "backup.restore.pending", 4,
                    new Dictionary<string,string> { ["requestId"] = operationId }));
                throw new BackupDeferredException("已提交恢复，备份计划还需同步。", ex);
            }
            return (previousPort, data.VpnPort);
        }
    }

    internal void Remove(string id, string sha256, string actor, string cookie)
    {
        lock (gate)
        {
            var catalog = Load();
            var item = Find(catalog, id);
            if (sha256 != item.Sha256) throw StoreFault.Conflict("备份已变更，请刷新。");
            store.RecordAudit(actor, "backup.remove.authorize", id, cookie);
            Retire(catalog, [item]);
            store.PublishActivity(new("vpn-backup", "backup.removed", 5, new Dictionary<string,string> { ["objectId"] = item.Id }));
        }
    }
    private void Retire(BackupCatalog catalog, BackupItem[] items)
    {
        var next = catalog with { Items = catalog.Items.Except(items).ToArray(), Removing = items };
        Save(CatalogFile, next);
        FinishRemoval(next);
    }
    private BackupCatalog FinishRemoval(BackupCatalog catalog)
    {
        if (catalog.Removing.Length == 0) return catalog;
        var fields = new Dictionary<string,string> { ["count"] = catalog.Removing.Length.ToString(CultureInfo.InvariantCulture) };
        try
        {
            foreach (var old in catalog.Removing) File.Delete(ItemPath(old));
            var completed = catalog with { Removing = [] };
            Save(CatalogFile, completed);
            if (cleanupDeferred) store.PublishActivity(new("vpn-backup", "backup.cleanup.recovered", 5, fields));
            cleanupDeferred = false;
            return completed;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 清单已保存待清理项。重复重试只计为同一个延期状态，实际清理完成才报告恢复。
            if (!cleanupDeferred) store.PublishActivity(new("vpn-backup", "backup.cleanup.deferred", 4, fields));
            cleanupDeferred = true;
            throw new BackupDeferredException("备份文件清理已延期。", ex);
        }
    }

    private static DateTimeOffset? Due(BackupCatalog catalog, DateTimeOffset now)
    {
        var slot = BackupScheduleTime.Slot(catalog.Schedule, now, before: true);
        return slot > (catalog.LastSlot ?? catalog.ChangedAt) ? slot : null;
    }
    internal void RunDue()
    {
        if (!store.IsInitialized()) return;
        lock (gate)
        {
            var catalog = Load();
            var now = clock.GetUtcNow();
            var plan = catalog.Schedule;
            try
            {
                if (Due(catalog, now) is { } slot)
                {
                    var data = store.ExportScheduledSettingsBackup(plan.Format);
                    var item = Write(catalog, data, plan.Format, "scheduled");
                    // 执行游标和文件清单同一次替换，重启后不会重复发布同一计划时间的备份。
                    catalog = catalog with { LastSlot = slot, LastRunAt = now, LastError = null };
                    Publish(catalog, item, "system", null);
                    catalog = catalog with { Items = [..catalog.Items, item] };
                }
                BackupItem[] expired = plan.RetentionDays == 0 ? [] :
                    catalog.Items.Where(x => x.Source == "scheduled" && x.CreatedAt < now.AddDays(-plan.RetentionDays)).ToArray();
                if (expired.Length > 0)
                {
                    store.RecordAudit("system", "backup.prune.authorize", $"count={expired.Length}");
                    Retire(catalog with { LastError = null }, expired);
                    store.PublishActivity(new("vpn-backup", "backup.cleanup.completed", 6,
                        new Dictionary<string,string> { ["count"] = expired.Length.ToString(CultureInfo.InvariantCulture) }));
                }
                else if (catalog.LastError != null)
                    Save(CatalogFile, catalog with { LastError = null });
            }
            catch
            {
                var current = Load();
                Save(CatalogFile, current with { LastRunAt = now, LastError = "备份或留存清理失败，请检查存储和可靠审计。"});
                throw;
            }
        }
    }
}

internal sealed class BackupDeferredException(string message, Exception cause) : IOException(message, cause);
