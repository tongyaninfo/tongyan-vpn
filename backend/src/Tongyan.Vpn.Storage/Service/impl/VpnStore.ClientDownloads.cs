using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    // 老清单只有前五个字段。文件 ID 仅在持久化清单内使用，不进入管理响应、首页或邮件快照。
    private sealed record StoredDownload(string Os, string Architecture, string FileName, string Url, bool Enabled, Guid? FileId = null)
    {
        public ClientDownloadItem ToItem(string? address) => new(Os, Architecture, FileName,
            FileId == null ? Url : address == null ? "" : address + ClientDownloadItem.SharePathPrefix + Uri.EscapeDataString(FileName),
            Enabled, Local: FileId != null);
    }

    private sealed record DownloadCatalog(int Revision, StoredDownload[] Items, string? Address)
    {
        public ClientDownloadSettings ToSettings() => new(Revision, Items.Select(item => item.ToItem(Address)).ToArray());
    }

    private static DownloadCatalog ReadDownloadCatalog(SqliteConnection db, SqliteTransaction? tx) =>
        Rows(db, tx, """
            SELECT d.revision,d.items_json,s.client_host,s.hostname,s.vpn_port
            FROM client_download_settings d LEFT JOIN settings s ON s.id=d.id WHERE d.id=1
            """, row => new DownloadCatalog(row.GetInt32(0), JsonSerializer.Deserialize<StoredDownload[]>(row.GetString(1))!,
                row.IsDBNull(2) ? null : ClientAccessAddress(row.GetString(2), row.GetString(3), row.GetInt32(4)))).Single();

    public ClientDownloadSettings GetClientDownloads()
    {
        using var db = Open();
        return ReadDownloadCatalog(db, null).ToSettings();
    }

    public ClientDownloadSettings SaveClientDownloads(ClientDownloadSettings input, string actor, string cookie) =>
        SaveDownloadCatalog(input, actor, cookie, null, null);

    private ClientDownloadSettings SaveDownloadCatalog(ClientDownloadSettings input, string actor, string cookie,
        string? uploadedName, Guid? uploadedId)
    {
        if (input.Items == null || input.Items.Length > ClientDownloadSettings.MaxItems)
            throw StoreFault.Invalid($"客户端清单最多可保存 {ClientDownloadSettings.MaxItems} 条记录。");

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie, uploadedId.HasValue ? "vpn_installer_upload" : "vpn_downloads_update");
        var previous = ReadDownloadCatalog(db, tx);
        if (input.Revision != previous.Revision) throw StoreFault.Conflict("客户端下载配置已变更，请刷新后重试。");

        var enabledPlatforms = new HashSet<(string Os, string Architecture)>();
        var localNames = new HashSet<string>(StringComparer.Ordinal);
        var items = new List<StoredDownload>();
        foreach (var item in input.Items)
        {
            if (item == null) throw StoreFault.Invalid("客户端清单包含空条目。");
            ValidateDownloadPlatform(item.Os, item.Architecture, item.Enabled, enabledPlatforms);
            if (item.Local)
            {
                if (!ClientDownloadItem.IsValidLocalFileName(item.FileName))
                    throw StoreFault.Invalid("本地文件名须为有效的单个文件名，且不超过 255 个 UTF-8 字节。");
                if (!localNames.Add(item.FileName))
                    throw StoreFault.Invalid("同一本地文件名只能配置一次。");
                var old = previous.Items.FirstOrDefault(x => x.FileId.HasValue && x.FileName == item.FileName);
                bool uploading = item.FileName == uploadedName;
                if (previous.Address == null && (uploading || item.Enabled && old?.Enabled != true))
                    throw StoreFault.Invalid("请先在系统设置中配置有效的 VPN 接入主机名，再上传或启用客户端文件。");
                Guid? id = uploading ? uploadedId : old?.FileId;
                if (id == null) throw StoreFault.Invalid("请先选择要上传的本地文件。");
                items.Add(new(item.Os, item.Architecture, item.FileName, "", item.Enabled, id));
            }
            else
            {
                var name = item.FileName?.Trim();
                if (!ClientDownloadItem.IsValidFileName(name))
                    throw StoreFault.Invalid("请输入有效的客户端文件名，不得包含路径。");
                var url = item.Url?.Trim();
                if (!ClientDownloadItem.IsValidUrl(url))
                    throw StoreFault.Invalid("下载地址须为不含登录凭据的完整 HTTPS 链接。");
                items.Add(new(item.Os, item.Architecture, name!, url!, item.Enabled));
            }
        }
        if (uploadedName != null && !localNames.Contains(uploadedName))
            throw StoreFault.Invalid("上传文件名与客户端清单中的本地文件名不匹配。");
        if (previous.Items.SequenceEqual(items)) return previous.ToSettings();
        var catalog = new DownloadCatalog(checked(previous.Revision + 1), items.ToArray(), previous.Address);
        var result = catalog.ToSettings();
        Run(db, tx, "UPDATE client_download_settings SET revision=$p0,items_json=$p1 WHERE id=1",
            catalog.Revision, JsonSerializer.Serialize(catalog.Items));
        // 审计记录修订与数量，不包含可能带有签名参数的下载地址。
        Audit(db, tx, actor, "client.downloads.update", $"revision={catalog.Revision} count={items.Count}",
            new Dictionary<string, string> { ["revision"] = catalog.Revision.ToString(CultureInfo.InvariantCulture) });
        CommitWithActivities(tx);
        var retired = previous.Items.Select(item => item.FileId).OfType<Guid>()
            .Except(items.Select(item => item.FileId).OfType<Guid>()).ToArray();
        RetireUnreferencedDownloads(retired);
        return result;
    }

    private static void ValidateDownloadPlatform(string os, string architecture, bool enabled,
        HashSet<(string Os, string Architecture)> enabledPlatforms)
    {
        if (os is not ("windows" or "macos" or "android" or "linux") || architecture is not ("x86" or "arm64" or "any"))
            throw StoreFault.Invalid("客户端操作系统或指令集无效。");
        // 保存和恢复使用同一规则，停用的历史版本不占用该平台的启用名额。
        if (enabled && !enabledPlatforms.Add((os, architecture)))
            throw StoreFault.Invalid("同一操作系统和指令集只能启用一个客户端。");
    }
}
