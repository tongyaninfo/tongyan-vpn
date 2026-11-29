using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private static void ValidateSettingsBackup(SettingsBackupData data)
    {
        if (data is not { Version: 1, Users.Length: > 0, Groups.Length: <= 256, Syslog: not null,
            Email: not null, ClientDownloads.Length: <= ClientDownloadSettings.MaxItems, ClientHost: not null })
            throw StoreFault.Invalid("配置备份版本或必需配置无效。");
        CleanTitle(data.Title);
        Port(data.VpnPort);
        NormalizeClientHost(data.ClientHost);
        if (data.SessionRetentionDays is int days) CheckRetentionDays(days);
        NormalizeSyslog(data.Syslog);
        ValidateSmtpAuthorizationCode(data.SmtpAuthorizationCode);
        bool hasCode = !string.IsNullOrEmpty(data.SmtpAuthorizationCode);
        if (hasCode != data.Email.HasAuthorizationCode)
            throw StoreFault.Invalid("邮件设置和授权码状态不一致。");
        NormalizeEmailSettings(data.Email, hasCode);

        var groupIds = ValidateBackupGroups(data.Groups);
        var pools = data.Groups.ToDictionary(g => g.Id,g => g.AddressPool);
        var reservedAddresses = new HashSet<(string Group,int Offset)>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var user in data.Users)
        {
            if (user == null || !IsBackupId(user.Id) || !ids.Add(user.Id) ||
                CleanName(user.Username) != user.Username || !names.Add(user.Username) ||
                user.Role is not ("Admin" or "User") || user.Revision <= 0 ||
                user.GroupIds is not { Length: <= 256 } || user.GroupIds.Any(id => !groupIds.Contains(id)) ||
                user.GroupIds.Distinct().Count() != user.GroupIds.Length || !IsBackupPasswordHash(user.PasswordHash))
                throw StoreFault.Invalid("备份账号标识、角色、口令摘要或所属组无效。");
            if (user.Email != null) NormalizeEmail(user.Email);
            if (user.StaticIpv4Offsets == null || user.StaticIpv4Offsets.Count > user.GroupIds.Length)
                throw StoreFault.Invalid("备份账号的静态 IP 配置无效。");
            foreach (var (group,offset) in user.StaticIpv4Offsets)
            {
                if (!user.GroupIds.Contains(group) || !reservedAddresses.Add((group,offset)))
                    throw StoreFault.Invalid("备份中的静态 IP 用户组无效或地址重复。");
                StaticIpAddress(pools[group],offset);
            }
        }
        if (!data.Users.Any(u => u.Enabled && u.Role == "Admin"))
            throw StoreFault.Invalid("配置备份须包含至少一个启用的管理员。");
        ValidateBackupDownloads(data.ClientDownloads);
    }

    private static HashSet<string> ValidateBackupGroups(GroupInfo[] groups)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var names = new HashSet<string>(StringComparer.Ordinal);
        var ranges = new List<(uint Start, uint End)>();
        foreach (var group in groups)
        {
            if (group == null || !IsBackupId(group.Id) || !ids.Add(group.Id) || group.Revision <= 0 ||
                group.Name is not { Length: > 0 and <= 64 } || group.Name != group.Name.Trim() || group.Name.Any(char.IsControl) ||
                !GroupNetworkInput.TryNetwork(group.AddressPool, out var pool) || pool.PrefixLength is < 16 or > 30 ||
                group.Mtu is < 576 or > 1500 || group.SessionTimeoutMinutes is < 1 or > 1440)
                throw StoreFault.Invalid("备份用户组的标识、地址池或隧道设置无效。");
            // SQLite 的内置 NOCASE 仅折叠 ASCII，允许原有非拉丁文字组名逐字往返。
            if (!names.Add(string.Concat(group.Name.Select(c => char.IsAsciiLetterUpper(c) ? char.ToLowerInvariant(c) : c))))
                throw StoreFault.Invalid("备份包含重复的组名。");
            CheckList(group.Dns, GroupNetworkInput.IsAddress, 8);
            CheckList(group.AllowedNetworks, s => GroupNetworkInput.TryNetwork(s, out _), GroupNetworkInput.AllowedLimit);
            CheckList(group.ExcludedRoutes, s => GroupNetworkInput.TryNetwork(s, out _), GroupNetworkInput.ExcludedLimit);
            NormalizeWelcomeBanner(group.WelcomeBanner);
            var range = PoolRange(group.AddressPool);
            if (ranges.Any(old => range.Start <= old.End && old.Start <= range.End))
                throw StoreFault.Invalid("备份用户组的地址池重叠。");
            ranges.Add(range);
        }
        return ids;
    }

    private static bool IsBackupId(string? value) => !string.IsNullOrEmpty(value) && value[0] != '0' &&
        long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var id) && id > 0;

    private static bool IsBackupPasswordHash(string? encoded)
    {
        // PBKDF2 v1 使用 16 字节盐及 32 字节派生值；恢复前校验，避免管理员导入不可登录的损坏摘要。
        if (encoded is not { Length: 72 } || !encoded.StartsWith("v1.", StringComparison.Ordinal) || encoded[27] != '.') return false;
        Span<byte> decoded = stackalloc byte[32];
        return Convert.TryFromBase64Chars(encoded.AsSpan(3,24), decoded, out int salt) && salt == 16 &&
            Convert.TryFromBase64Chars(encoded.AsSpan(28), decoded, out int key) && key == 32;
    }

    private static void ValidateBackupDownloads(SettingsBackupDownload[] downloads)
    {
        var enabledPlatforms = new HashSet<(string Os, string Architecture)>();
        var localNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var d in downloads)
        {
            if (d == null) throw StoreFault.Invalid("备份客户端清单包含空条目。");
            ValidateDownloadPlatform(d.Os, d.Architecture, d.Enabled, enabledPlatforms);
            if (d.FileId.HasValue)
            {
                if (d.FileId == Guid.Empty || !ClientDownloadItem.IsValidLocalFileName(d.FileName) || d.Url != "" || !localNames.Add(d.FileName))
                    throw StoreFault.Invalid("备份客户端本地文件标识或文件名无效。");
            }
            else if (!ClientDownloadItem.IsValidFileName(d.FileName) || !ClientDownloadItem.IsValidUrl(d.Url))
                throw StoreFault.Invalid("备份客户端外部下载链接或文件名无效。");
        }
    }
}
