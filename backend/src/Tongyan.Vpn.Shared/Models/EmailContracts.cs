namespace Tongyan.Vpn.Shared.Models;

/// <summary>SMTP 配置只返回授权码是否存在。所有自动通知须显式开启。</summary>
public record EmailSettings
{
    public bool Enabled { get; init; }
    public string Host { get; init; } = "";
    public int Port { get; init; } = 465;
    public bool UseSsl { get; init; } = true;
    public string TlsMode { get; init; } = "implicit";
    public string SenderEmail { get; init; } = "";
    public string Username { get; init; } = "";
    public string SenderName { get; init; } = "通研VPN";
    public string SubjectPrefix { get; init; } = "[通研VPN]";
    public string[] Recipients { get; init; } = [];
    public bool VpnLogins { get; init; } = true;
    public bool AdminLogins { get; init; } = true;
    public bool LoginSuccess { get; init; }
    public bool LoginFailure { get; init; }
    public bool Lock { get; init; }
    public bool Unlock { get; init; }
    public int SuccessMinutes { get; init; } = 10;
    public int FailureMinutes { get; init; } = 10;
    public int HourlyLimit { get; init; } = 60;
    public bool HasAuthorizationCode { get; init; }
    public int Revision { get; init; } = 1;
}
public sealed record EmailSettingsRequest : EmailSettings
{
    public string? AuthorizationCode { get; init; }
    public bool ClearAuthorizationCode { get; init; }
    public override string ToString() => nameof(EmailSettingsRequest);
}
public sealed record EmailTestRequest(string Recipient, int Revision);
public sealed record EmailEventContext(string Entry, string? Username, string? SourceIp, string? Scope,
    DateTimeOffset? ExpiresUtc, string[] Changes, DateTimeOffset? LastOccurredUtc = null, bool IsSummary = false,
    string? ClientAddress = null, string[]? GroupNames = null, bool IncludesNewPassword = false,
    string? UserId = null, int? UserRevision = null, bool? UserEnabled = null, ClientDownloadItem[]? ClientDownloads = null,
    string? LoginGroupName = null)
{
    // 单次 VPN 登录的主题同时用于入队记录和实际投递。
    public string? GetVpnLoginTitle(string kind)
    {
        if (Entry != "vpn" || IsSummary) return null;
        return kind switch
        {
            "loginSuccess" => $"用户[{Username ?? "未知账号"}]->组[{LoginGroupName ?? "未知组"}]登录成功",
            "loginFailure" => $"用户[{Username ?? "未知账号"}]->组[{LoginGroupName ?? "未知组"}]登录失败",
            _ => null
        };
    }
}
public sealed record EmailMessageRow(string Id, string Kind, string Status, string Recipient, string Subject,
    int Count, int Attempts, DateTimeOffset OccurredUtc, DateTimeOffset? SentUtc, string? ErrorCode, string? AuditId);
public sealed record EmailMessageDetail(EmailMessageRow Record, EmailEventContext Context, string SubjectPrefix, string? Html, string? PlainText);
public sealed record EmailDeliveryJob(EmailMessageDetail Message, EmailSettings Settings, int Attempt);
