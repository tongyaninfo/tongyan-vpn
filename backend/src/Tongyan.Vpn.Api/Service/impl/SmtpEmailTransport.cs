using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed class SmtpEmailTransport : IEmailTransport
{
    private readonly Func<SmtpClient, EmailSettings, SecureSocketOptions, CancellationToken, Task> connect;

    public SmtpEmailTransport() : this(ConnectAsync) { }

    // 测试可注入内存协议流，仍运行 MailKit 实际的 SMTP 对话和 MIME 编码。
    internal SmtpEmailTransport(Func<SmtpClient, EmailSettings, SecureSocketOptions, CancellationToken, Task> connect) =>
        this.connect = connect;

    internal static bool IsPrivateRelay(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        var bytes = address.GetAddressBytes();
        return address.AddressFamily == AddressFamily.InterNetworkV6 ? (bytes[0] & 0xfe) == 0xfc
            : bytes[0] == 10 || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) || (bytes[0] == 192 && bytes[1] == 168);
    }

    private static async Task ConnectAsync(SmtpClient client, EmailSettings settings, SecureSocketOptions security, CancellationToken token)
    {
        if (security != SecureSocketOptions.None)
        {
            await client.ConnectAsync(settings.Host, settings.Port, security, token);
            return;
        }
        // 明文中继只连接受信内网地址。连接使用本次校验的地址，避免 DNS 二次解析绕过检查。
        var addresses = IPAddress.TryParse(settings.Host, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(settings.Host, token);
        var allowed = addresses.Where(IsPrivateRelay).ToArray();
        if (allowed.Length == 0) throw new PrivateRelayRequiredException();
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(allowed, settings.Port, token);
            await client.ConnectAsync(socket, settings.Host, settings.Port, security, token);
        }
        catch { socket.Dispose(); throw; }
    }

    private sealed class PrivateRelayRequiredException : Exception;

    public async Task<EmailTransportResult> SendAsync(EmailDeliveryJob job, EmailContent content,
        string authorizationCode, Func<bool> beginSubmission, CancellationToken token)
    {
        var settings = job.Settings;
        var setting = settings.UseSsl ? settings.TlsMode switch
        {
            "implicit" => SecureSocketOptions.SslOnConnect, "starttls" => SecureSocketOptions.StartTls,
            _ => throw new InvalidDataException("SMTP 加密模式无效。")
        } : SecureSocketOptions.None;
        if (setting == SecureSocketOptions.None && (settings.HasAuthorizationCode || authorizationCode.Length > 0))
            return new("failed", "SMTP_TLS_REQUIRED");

        using var message = new MimeMessage();
        message.From.Add(new MailboxAddress(settings.SenderName, settings.SenderEmail));
        message.To.Add(new MailboxAddress("", job.Message.Record.Recipient));
        message.Subject = content.Subject;
        message.MessageId = $"notification.{job.Message.Record.Id}@{message.From.Mailboxes.Single().Domain}";
        message.Body = new BodyBuilder { TextBody = content.PlainText, HtmlBody = content.Html }.ToMessageBody();

        using var smtp = new SmtpClient { Timeout = 20000, SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var submitting = false;
        try
        {
            await connect(smtp, settings, setting, deadline.Token);
            if (settings.HasAuthorizationCode)
                await smtp.AuthenticateAsync(string.IsNullOrEmpty(settings.Username) ? settings.SenderEmail : settings.Username,
                    authorizationCode, deadline.Token);

            // 在将消息交给 SMTP 之前持久化该阶段。丢失最终回执或提交后进程退出时不能自动重复发送。
            if (!beginSubmission()) return new("failed", "SMTP_JOB_CHANGED");
            submitting = true;
            await smtp.SendAsync(message, deadline.Token);
            // 收到最终接受响应即可记账。QUIT 或关闭连接失败不会改变已接受的事实。
            return new("accepted");
        }
        catch (SmtpCommandException ex)
        {
            var code = (int)ex.StatusCode;
            return code is >= 400 and < 500 ? new("retry", "SMTP_TEMPORARY_REJECTION")
                : new("failed", "SMTP_REJECTED");
        }
        catch (PrivateRelayRequiredException) { return new("failed", "SMTP_PRIVATE_RELAY_REQUIRED"); }
        catch (MailKit.Security.AuthenticationException) { return new("failed", "SMTP_AUTH_FAILED"); }
        catch (Exception ex) when (ex is SslHandshakeException or System.Security.Authentication.AuthenticationException or NotSupportedException)
        { return new("failed", "SMTP_TLS_FAILED"); }
        catch (Exception ex) when (ex is IOException or SocketException or TimeoutException or OperationCanceledException or SmtpProtocolException)
        {
            return submitting ? new("unknown", "SMTP_ACK_UNKNOWN") : new("retry", "SMTP_CONNECTION_FAILED");
        }
    }
}
