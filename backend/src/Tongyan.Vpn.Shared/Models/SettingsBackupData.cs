namespace Tongyan.Vpn.Shared.Models;

/// <summary>两个文件格式共用的配置合同。只包含有效配置，不含证书、会话和运行历史。</summary>
public sealed record SettingsBackupData(int Version, string Title, int VpnPort, string ClientHost,
    SettingsBackupUser[] Users, GroupInfo[] Groups, SyslogSettings Syslog, EmailSettings Email,
    string? SmtpAuthorizationCode, SettingsBackupDownload[] ClientDownloads, int? SessionRetentionDays)
{
    public SettingsBackupSchedule Schedule { get; init; } = SettingsBackupSchedule.Default;
    public override string ToString() => nameof(SettingsBackupData);
}

public sealed record SettingsBackupUser(string Id, string Username, string Role, bool Enabled, string PasswordHash,
    string? Email, bool AllowMultiLogin, bool AllowIntraGroupAccess, bool AllowCrossGroupAccess, string[] GroupIds,
    int Revision)
{
    // 旧版备份没有此字段，空字典表示该账号各组均采用动态地址。
    public Dictionary<string,int> StaticIpv4Offsets { get; init; } = [];
    public override string ToString() => nameof(SettingsBackupUser);
}

// 本地安装包只记录项目分配的文件标识，下载地址由目标环境在读取清单时生成。
public sealed record SettingsBackupDownload(string Os, string Architecture, string FileName, string Url,
    bool Enabled, Guid? FileId);
public sealed record SettingsBackupPreview(string State, string[] MissingClientFiles);
