using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private string DownloadDirectory => Path.Combine(DataDirectory, "client-packages");
    private string DownloadPath(Guid id) => Path.Combine(DownloadDirectory, $"{id:N}.pkg");
    private static StoreFault DownloadStorageUnavailable() =>
        new(503, "STORAGE_UNAVAILABLE", "客户端安装包存储暂不可用。");

    public async Task<ClientDownloadSettings> SaveClientDownloadFileAsync(ClientDownloadSettings input,
        string fileName, Func<Stream, CancellationToken, Task> writeContent, string actor, string cookie, CancellationToken token)
    {
        if (!ClientDownloadItem.IsValidLocalFileName(fileName) ||
            input.Items is not { Length: > 0 and <= ClientDownloadSettings.MaxItems } ||
            input.Items.Count(item => item is { Local: true } && item.FileName == fileName) != 1)
            throw StoreFault.Invalid("上传文件须与客户端清单中的唯一本地文件名匹配。");

        // 先检查资格和修订，再接收大文件。流式传输不占用数据库事务，最终发布时重新校验。
        using (var db = Open())
        using (var tx = db.BeginTransaction(deferred: true))
        {
            RequireAdmin(db, tx, actor, cookie, "vpn_installer_upload");
            var current = ReadDownloadCatalog(db, tx);
            if (current.Revision != input.Revision) throw StoreFault.Conflict("客户端下载配置已变更，请刷新后重试。");
            if (current.Address == null) throw StoreFault.Invalid("请先在系统设置中配置有效的 VPN 接入主机名，再上传客户端文件。");
        }

        token.ThrowIfCancellationRequested();
        var id = Guid.NewGuid();
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan
        };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        FileStream file;
        try
        {
            CreatePrivateDirectory(DownloadDirectory);
            file = new FileStream(DownloadPath(id), options);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            throw DownloadStorageUnavailable();
        }
        bool receiving = false;
        try
        {
            await using (file)
            {
                // 输入流错误交给 HTTP 层识别请求是否中断。发布阶段只把本地 I/O 错误转换成存储不可用。
                receiving = true;
                await writeContent(file, token);
                receiving = false;
                if (file.Length == 0) throw StoreFault.Invalid("请选择非空的客户端文件。");
                if (file.Length > ClientDownloadSettings.MaxFileBytes)
                    throw new StoreFault(413, "CLIENT_FILE_TOO_LARGE", "客户端文件不能超过 256 MiB。");
                // 完整内容先持久化，再允许 SQLite 发布这个 ID。
                file.Flush(flushToDisk: true);
            }
            token.ThrowIfCancellationRequested();
            return SaveDownloadCatalog(input, actor, cookie, fileName, id);
        }
        catch (Exception failure)
        {
            // 即使事务提交后进程遇到异常，也不可删除已经被清单引用的完整文件。
            RetireUnreferencedDownloads([id]);
            if (!receiving && failure is (IOException or UnauthorizedAccessException)) throw DownloadStorageUnavailable();
            throw;
        }
    }

    public FileStream? OpenClientDownload(string fileName)
    {
        if (!ClientDownloadItem.IsValidLocalFileName(fileName)) return null;
        using var db = Open();
        // 替换可能发生在读取清单与打开文件之间。已打开的句柄继续读取旧版，尚未打开则重读最新清单。
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var match = ReadDownloadCatalog(db, null).Items.FirstOrDefault(item =>
                item.FileId.HasValue && item.Enabled && item.FileName == fileName);
            if (match?.FileId is not { } id) return null;
            try
            {
                return new FileStream(DownloadPath(id), new FileStreamOptions
                {
                    Mode = FileMode.Open, Access = FileAccess.Read, Share = FileShare.Read | FileShare.Delete,
                    Options = FileOptions.Asynchronous | FileOptions.SequentialScan
                });
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { throw DownloadStorageUnavailable(); }
        }
        // 两次读到已发布的条目却都打不开文件，属于源故障；未登记或刚下架在上方已返回。
        throw DownloadStorageUnavailable();
    }

    /// <summary>仅由已取得独占实例锁的管理进程在接受请求之前调用，恢复中断上传或回收时遗留的文件。</summary>
    public void RecoverClientDownloadFiles()
    {
        if (!Directory.Exists(DownloadDirectory)) return;
        using var db = Open();
        var used = ReadDownloadCatalog(db, null).Items.Select(i => i.FileId).ToHashSet();
        foreach (string file in Directory.EnumerateFiles(DownloadDirectory, "*.pkg", SearchOption.TopDirectoryOnly))
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out var id) && !used.Contains(id))
                RetireDownloadFile(id);
    }

    private void RetireDownloadFile(Guid id)
    {
        try { File.Delete(DownloadPath(id)); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // 公开能力由事务中的清单决定。残留私有文件在下次管理进程启动时再次回收。
            PublishActivity(new("vpn-storage", "download.cleanup.deferred", 4));
        }
    }

    private void RetireUnreferencedDownloads(Guid[] candidates)
    {
        if (candidates.Length == 0) return;
        try
        {
            // 配置恢复可以重新引用已有包。核对引用与回收共用写锁，不给并行恢复留下读删间隙。
            using var db = Open();
            using var tx = db.BeginTransaction(deferred: false);
            var current = ReadDownloadCatalog(db, tx).Items;
            foreach (var id in candidates)
                if (!current.Any(item => item.FileId == id)) RetireDownloadFile(id);
        }
        catch (Exception error) when (error is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
        {
            PublishActivity(new("vpn-storage", "download.cleanup.deferred", 4));
        }
    }
}
