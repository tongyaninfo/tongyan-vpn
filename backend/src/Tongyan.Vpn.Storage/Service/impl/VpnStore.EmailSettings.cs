using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private static EmailSettings ReadEmailSettings(SqliteConnection db, SqliteTransaction? tx) =>
        JsonSerializer.Deserialize<EmailSettings>((string)One(db, tx, "SELECT configuration FROM email_settings WHERE id=1")!)!;

    public EmailSettings GetEmailSettings()
    {
        using var db = Open();
        return ReadEmailSettings(db, null);
    }

    public static string NormalizeEmail(string value)
    {
        var address = value?.Trim() ?? "";
        if (address.Length is 0 or > 254 || address.Any(char.IsControl) ||
            !MailAddress.TryCreate(address, out var parsed) || parsed.Address != address || !address.Contains('@'))
            throw StoreFault.Invalid("请输入单个有效邮箱地址。");
        return parsed.Address;
    }

    private static string MailText(string? text, int limit)
    {
        if (text == null || text.Length > limit || text.Any(char.IsControl))
            throw StoreFault.Invalid("邮件配置字段长度或内容无效。");
        return text.Trim();
    }

    private static void ValidateSmtpAuthorizationCode(string? value)
    {
        if (value != null && (value.Length > 512 || value.Any(char.IsControl)))
            throw StoreFault.Invalid("SMTP 授权码设置无效。");
    }

    private static EmailSettings NormalizeEmailSettings(EmailSettings input, bool hasCode)
    {
        if (input.TlsMode is not ("implicit" or "starttls") || input.Recipients == null || input.Recipients.Length > 32 ||
            input.SuccessMinutes is < 1 or > 1440 || input.FailureMinutes is < 1 or > 1440 || input.HourlyLimit is < 5 or > 10000)
            throw StoreFault.Invalid("邮件安全模式、收件人数量或频率设置无效。");
        if (input.Port is < 1 or > 65535) throw StoreFault.Invalid("SMTP 端口须在 1 至 65535 之间。");
        var host = NormalizeHost(input.Host, input.Enabled, "SMTP");
        var recipients = input.Recipients.Select(NormalizeEmail).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var sender = string.IsNullOrWhiteSpace(input.SenderEmail) ? "" : NormalizeEmail(input.SenderEmail);
        var username = MailText(input.Username, 254);
        var prefix = MailText(input.SubjectPrefix, 80);
        var senderName = MailText(input.SenderName, 80);
        if (!input.UseSsl && (hasCode || username.Length != 0))
            throw StoreFault.Invalid("无加密连接仅支持无认证中继，请清除授权码及认证账号。");
        if (input.Enabled && username.Length != 0 && !hasCode)
            throw StoreFault.Invalid("启用 SMTP 身份认证须填写授权码。");
        if (input.Enabled && (host.Length == 0 || sender.Length == 0 || recipients.Length == 0))
            throw StoreFault.Invalid("启用自动通知须配置 SMTP 主机、发件邮箱和收件人。");
        if (hasCode && (host.Length == 0 || sender.Length == 0))
            throw StoreFault.Invalid("保存授权码前须填写 SMTP 主机和发件邮箱。");
        return new EmailSettings
        {
            Enabled = input.Enabled, Host = host, Port = input.Port, UseSsl = input.UseSsl,
            TlsMode = input.TlsMode, SenderEmail = sender, Username = username, SenderName = senderName,
            SubjectPrefix = prefix, Recipients = recipients, VpnLogins = input.VpnLogins, AdminLogins = input.AdminLogins,
            LoginSuccess = input.LoginSuccess, LoginFailure = input.LoginFailure, Lock = input.Lock, Unlock = input.Unlock,
            SuccessMinutes = input.SuccessMinutes, FailureMinutes = input.FailureMinutes, HourlyLimit = input.HourlyLimit,
            HasAuthorizationCode = hasCode, Revision = input.Revision
        };
    }

    public EmailSettings SaveEmailSettings(EmailSettingsRequest input, string actor, string cookie)
    {
        bool replace = !string.IsNullOrEmpty(input.AuthorizationCode);
        ValidateSmtpAuthorizationCode(input.AuthorizationCode);
        if (replace && input.ClearAuthorizationCode) throw StoreFault.Invalid("SMTP 授权码设置无效。");
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie, "vpn_email_configure");
        var old = ReadEmailSettings(db, tx);
        if (old.Revision != input.Revision) throw StoreFault.Conflict("邮件配置已变更，请刷新后重试。");
        bool hasCode = replace || (old.HasAuthorizationCode && !input.ClearAuthorizationCode);
        var settings = NormalizeEmailSettings(input, hasCode);
        // 更改凭据所用服务器或身份时必须重新授权，防止授权码随旧配置发到新主机。
        if (hasCode && !replace && (old.Host != settings.Host || old.Port != settings.Port || old.Username != settings.Username ||
                (settings.Username.Length == 0 && old.SenderEmail != settings.SenderEmail)))
            throw StoreFault.Invalid("修改 SMTP 目标或认证身份时请重新输入授权码，或显式清除。");
        if (!replace && JsonSerializer.Serialize(old) == JsonSerializer.Serialize(settings)) return old;
        settings = settings with { Revision = checked(old.Revision + 1) };
        Run(db, tx, """
            UPDATE email_settings SET configuration=$p0,credential=CASE WHEN $p1 THEN $p2 ELSE credential END WHERE id=1
            """, JsonSerializer.Serialize(settings), replace || input.ClearAuthorizationCode, replace ? input.AuthorizationCode : null);
        // 测试请求绑定当次保存的修订。收件人或规则被撤销时，旧的排队通知不能在再次启用后补发。
        int suppressed = Run(db, tx, """
            UPDATE email_messages SET status='suppressed',error='EMAIL_CONFIG_CHANGED'
            WHERE status IN ('pending','retry') AND kind NOT IN ('userCreated','userUpdated') AND (
                kind='test' OR NOT $p0 OR NOT EXISTS (
                    SELECT 1 FROM json_each($p1) WHERE value=email_messages.recipient COLLATE NOCASE)
                OR (kind='lock' AND NOT $p2) OR (kind='unlock' AND NOT $p3)
                OR (kind IN ('loginSuccess','loginFailure') AND (
                    (kind='loginSuccess' AND NOT $p4) OR (kind='loginFailure' AND NOT $p5)
                    OR (json_extract(context,'$.Entry')='vpn' AND NOT $p6)
                    OR (json_extract(context,'$.Entry')='admin' AND NOT $p7))))
            """, settings.Enabled, JsonSerializer.Serialize(settings.Recipients), settings.Lock, settings.Unlock,
            settings.LoginSuccess, settings.LoginFailure, settings.VpnLogins, settings.AdminLogins);
        StageSuppressedMail(tx, suppressed, "EMAIL_CONFIG_CHANGED");
        // 新开启的规则或重新加入的收件人从新窗口开始。测试邮件限频跨配置修订保持。
        if (old.Enabled != settings.Enabled || old.LoginSuccess != settings.LoginSuccess ||
            old.LoginFailure != settings.LoginFailure || old.AdminLogins != settings.AdminLogins ||
            old.VpnLogins != settings.VpnLogins || old.SuccessMinutes != settings.SuccessMinutes ||
            old.FailureMinutes != settings.FailureMinutes ||
            !old.Recipients.SequenceEqual(settings.Recipients, StringComparer.OrdinalIgnoreCase))
            Run(db, tx, "DELETE FROM email_windows WHERE key NOT LIKE 'test:%'");
        Audit(db, tx, actor, "email.settings.update", $"revision={settings.Revision}");
        CommitWithActivities(tx);
        return settings;
    }

    // 旧版将 AES-GCM 密文保存为 SQLite BLOB，新版直接绑定 TEXT，两种格式可可靠区分。
    private void MigrateLegacySmtpCredential(SqliteConnection db, SqliteTransaction tx)
    {
        if (One(db, tx, "SELECT credential FROM email_settings WHERE typeof(credential)='blob'") is not byte[] legacy) return;
        try
        {
            var plain = DecryptLegacySmtpCredential(legacy);
            Run(db, tx, "UPDATE email_settings SET credential=$p0 WHERE id=1", plain);
        }
        catch (StoreFault)
        {
            // 旧密钥丢失时仍允许管理员进入设置重新填写；发送和导出明确报错，保留原值。
            Console.Error.WriteLine("vpn-mail smtp.credential.pending severity=4");
            PublishStartupActivity(new("vpn-mail", "smtp.credential.pending", 4));
        }
    }

    private string DecryptLegacySmtpCredential(byte[] data)
    {
        byte[]? key = null, plain = null;
        try
        {
            string path = Path.Combine(DataDirectory, "smtp-credential.key");
            if (data.Length <= 28 || !File.Exists(path) || new FileInfo(path).Length != 32 ||
                File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint) ||
                (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & ~(UnixFileMode.UserRead | UnixFileMode.UserWrite)) != 0))
                throw UnavailableSmtpCredential();
            key = File.ReadAllBytes(path);
            plain = new byte[data.Length - 28];
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(data.AsSpan(0, 12), data.AsSpan(28), data.AsSpan(12, 16), plain, "vpn-smtp-v1"u8);
            return Encoding.UTF8.GetString(plain);
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            throw UnavailableSmtpCredential();
        }
        finally
        {
            if (plain != null) CryptographicOperations.ZeroMemory(plain);
            if (key != null) CryptographicOperations.ZeroMemory(key);
        }
    }

    private static StoreFault UnavailableSmtpCredential() =>
        new(503, "EMAIL_CREDENTIAL_UNAVAILABLE", "SMTP 授权码不可读，请在通知设置中重新填写。");

    private string ReadSmtpCredential(SqliteConnection db, SqliteTransaction tx, EmailSettings settings)
    {
        if (!settings.HasAuthorizationCode) return "";
        return One(db, tx, "SELECT credential FROM email_settings WHERE id=1") switch
        {
            string { Length: > 0 } value => value,
            byte[] legacy => DecryptLegacySmtpCredential(legacy),
            _ => throw UnavailableSmtpCredential()
        };
    }

    public string ReadSmtpCredential(int revision)
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        var settings = ReadEmailSettings(db, tx);
        if (settings.Revision != revision) throw StoreFault.Conflict("邮件配置已变更。");
        return ReadSmtpCredential(db, tx, settings);
    }
}
