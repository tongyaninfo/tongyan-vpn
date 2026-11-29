using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Service.impl;

internal static partial class McpBusinessTools
{
    private sealed record UploadPart(string Stage, string? TransferId = null, long? Offset = null, string? Base64 = null,
        long? Size = null, string? Sha256 = null);
    private sealed record BackupUpload(UploadPart Transfer, string? Format = null);
    private sealed record InstallerUpload(UploadPart Transfer, int? Revision = null, string? Os = null,
        string? Architecture = null, string? FileName = null, bool? Enabled = null);
    private sealed record DownloadPart(string Stage, string? TransferId = null, long? Offset = null);
    private sealed record BackupDownload(DownloadPart Transfer, string? Id = null);
    private sealed record CsvDownload(DownloadPart Transfer, string? GroupId = null, string? Search = null);
    private const string UploadGuide = "分块上传。begin 提供 size 和 sha256；append 提供 transferId、offset、base64（每块最多 48 KiB）；" +
        "commit 提供 transferId 并提交。close 可取消。传输连续空闲 15 分钟失效。";
    private const string DownloadGuide = "分块下载。begin 创建传输，read 提供 transferId、offset，从 0 起按 nextOffset 读取 Base64，" +
        "直到 done 为 true，然后 close 释放句柄。";
    private static IEnumerable<Registration> FileTools()
    {
        yield return AsyncTool<UploadPart>("vpn_static_ip_import", "静态 IP", "从 UTF-8 CSV 原子导入静态 IP", true, (c,a) =>
            Upload(c, a, StaticIpCsv.MaxBytes, async content =>
            {
                var rows = await StaticIpCsv.ReadAsync(content, c.Token);
                return new { count = c.Store.ImportStaticIps(rows, c.Actor, c.Credential) };
            }), UploadGuide + "CSV 首行为 username,group,ip，最大 4 MiB。");
        yield return Tool<CsvDownload>("vpn_static_ip_export", "静态 IP", "按筛选条件导出静态 IP CSV", false, (c,a) =>
        {
            if (a.Transfer.Stage != "begin" && (a.GroupId != null || a.Search != null)) throw InvalidStage();
            return Download(c, a.Transfer, () => (new MemoryStream(StaticIpCsv.Write(
                c.Store.ExportStaticIps(a.GroupId, a.Search, c.Actor, c.Credential)), false), "static-ips.csv"));
        }, DownloadGuide + "仅 begin 接受 groupId 和 search。");
        yield return AsyncTool<BackupUpload>("vpn_backup_import", "备份与恢复", "分块导入 JSON 或 SQLite 备份", true, (c,a) =>
        {
            if (a.Transfer.Stage == "commit" ? a.Format is not ("json" or "sqlite") : a.Format != null) throw InvalidStage();
            return Upload(c, a.Transfer, SettingsBackupFile.MaxBytes, async content =>
                await c.Service<SettingsBackups>().UploadAsync(a.Format!, content, c.Actor, c.Credential, c.Token));
        }, UploadGuide + "仅 commit 同时指定 format 为 json 或 sqlite。最大 64 MiB。");
        yield return Tool<BackupDownload>("vpn_backup_download", "备份与恢复", "下载包含凭据的完整备份", true, (c,a) =>
        {
            if (a.Transfer.Stage == "begin" ? string.IsNullOrEmpty(a.Id) : a.Id != null) throw InvalidStage();
            return Download(c, a.Transfer, () => c.Service<SettingsBackups>().Download(a.Id!, c.Actor, c.Credential));
        }, DownloadGuide + "仅 begin 指定备份 id。成品包含账号哈希和 SMTP 授权码。");
        yield return AsyncTool<InstallerUpload>("vpn_installer_upload", "客户端下载安装包", "上传一个本地客户端安装包", true, (c,a) =>
        {
            if (a.Transfer.Stage == "commit")
            {
                if (a.Revision is null || a.Os == null || a.Architecture == null ||
                    !ClientDownloadItem.IsValidLocalFileName(a.FileName) || a.Enabled == null) throw InvalidStage();
            }
            else if (a.Revision != null || a.Os != null || a.Architecture != null || a.FileName != null || a.Enabled != null) throw InvalidStage();
            return Upload(c, a.Transfer, ClientDownloadSettings.MaxFileBytes, async content =>
            {
                var current = c.Store.GetClientDownloads();
                EnsureRevision(current.Revision, a.Revision!.Value);
                // 仅修改匹配的一个安装包。上传权限不能替换整张下载清单。
                var selected = new ClientDownloadItem(a.Os!, a.Architecture!, a.FileName!, "", a.Enabled!.Value, true);
                var list = current.Items.ToList();
                int index = list.FindIndex(i => i.FileName == selected.FileName);
                if (index < 0) list.Add(selected);
                else list[index] = selected;
                var saved = await c.Store.SaveClientDownloadFileAsync(new(current.Revision, [..list]), selected.FileName,
                    (destination, cancel) => content.CopyToAsync(destination, cancel), c.Actor, c.Credential, c.Token);
                return new { saved.Revision, item = saved.Items.Single(i => i.Local && i.FileName == selected.FileName) };
            });
        }, UploadGuide + "仅 commit 提供 revision、os、architecture、fileName、enabled；新增或替换该文件。最大 256 MiB。");
    }
    private static StoreFault InvalidStage() => StoreFault.Invalid("缺少本阶段所需字段，或传入了其他阶段的字段。");
    private static async Task<object?> Upload(Call c, UploadPart a, long limit, Func<Stream, Task<object?>> commit)
    {
        var service = c.Service<McpFileTransfers>();
        switch (a)
        {
            case { Stage: "begin", Size: not null, Sha256: not null, TransferId: null, Offset: null, Base64: null }:
                return service.StartUpload(c.KeyId, c.Name, a.Size.Value, limit, a.Sha256);
            case { Stage: "append", TransferId: not null, Offset: not null, Base64: not null, Size: null, Sha256: null }:
                return service.Append(c.KeyId, c.Name, a.TransferId, a.Offset, a.Base64);
            case { Stage: "commit", TransferId: not null, Offset: null, Base64: null, Size: null, Sha256: null }:
                using (var content = service.FinishUpload(c.KeyId, c.Name, a.TransferId)) return await commit(content);
            case { Stage: "close", TransferId: not null, Offset: null, Base64: null, Size: null, Sha256: null }:
                return service.Cancel(c.KeyId, c.Name, a.TransferId);
            default: throw InvalidStage();
        }
    }
    private static object Download(Call c, DownloadPart a, Func<(Stream Content, string Name)> open)
    {
        var service = c.Service<McpFileTransfers>();
        return a switch
        {
            { Stage: "begin", TransferId: null, Offset: null } => service.StartDownload(c.KeyId, c.Name, open),
            { Stage: "read", TransferId: not null, Offset: not null } => service.Read(c.KeyId, c.Name, a.TransferId, a.Offset),
            { Stage: "close", TransferId: not null, Offset: null } => service.Cancel(c.KeyId, c.Name, a.TransferId),
            _ => throw InvalidStage()
        };
    }
}
