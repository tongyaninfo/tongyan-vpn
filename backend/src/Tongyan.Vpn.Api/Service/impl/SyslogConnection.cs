using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed class DeliveryFault(string code) : Exception(code)
{
    internal string Code => Message;
}

/// <summary>由发送协调器串行使用。地址、协议或信任策略改变后换用新实例。</summary>
internal sealed class SyslogConnection(SyslogSettings target) : ISyslogConnection
{
    private TcpClient? tcp;
    private Socket? udp;
    private Stream? stream;
    private RelpClientSession? relp;

    public async Task<string> SendAsync(byte[] bytes, CancellationToken cancel)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        string fault = "SYSLOG_CONNECT_FAILED";
        try
        {
            if (target.Protocol == "udp")
            {
                if (udp == null)
                {
                    var addresses = await Dns.GetHostAddressesAsync(target.Host, token);
                    if (addresses.Length == 0) throw new DeliveryFault(fault);
                    udp = new Socket(addresses[0].AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    await udp.ConnectAsync(new IPEndPoint(addresses[0], target.Port), token);
                }
                fault = "SYSLOG_WRITE_FAILED";
                return await SendDatagramAsync(udp, bytes, token);
            }
            if (stream == null)
            {
                tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(target.Host, target.Port, token);
                stream = tcp.GetStream();
                if (target.Protocol == "tls")
                {
                    fault = "SYSLOG_TLS_FAILED";
                    // 放宽验证只属于此目标。协议协商错误和缺失服务器证书仍会失败。
                    var tls = new SslStream(stream);
                    stream = tls;
                    await tls.AuthenticateAsClientAsync(TlsOptions(target), token);
                }
                else if (target.Protocol == "relp")
                {
                    relp = new RelpClientSession(stream);
                    await relp.OpenAsync(token);
                }
                else if (target.Protocol != "tcp") throw new DeliveryFault("SYSLOG_TARGET_INVALID");
            }
            fault = "SYSLOG_WRITE_FAILED";
            if (relp != null)
            {
                await relp.SendAsync(bytes, token);
                return "relp-ack";
            }
            await WriteFrameAsync(stream, bytes, token);
            return "local-write";
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested) { Reset(); throw new DeliveryFault("SYSLOG_TIMEOUT"); }
        catch (Exception ex) when (ex is SocketException or IOException or AuthenticationException)
        { Reset(); throw new DeliveryFault(fault); }
        catch { Reset(); throw; }
    }

    internal static async Task<string> SendDatagramAsync(Socket socket, byte[] message, CancellationToken token)
    {
        // 数据报本身就是消息边界，一次发送一条完整报文。
        if (await socket.SendAsync(message, SocketFlags.None, token) != message.Length)
            throw new DeliveryFault("SYSLOG_WRITE_FAILED");
        return "local-datagram";
    }

    internal static SslClientAuthenticationOptions TlsOptions(SyslogSettings settings) => new()
    {
        TargetHost = settings.Host, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        CertificateRevocationCheckMode = X509RevocationMode.Online,
        RemoteCertificateValidationCallback = (_, cert, _, errors) =>
            cert != null && (errors == SslPolicyErrors.None || settings.IgnoreSslErrors)
    };

    internal static async Task WriteFrameAsync(Stream stream, byte[] bytes, CancellationToken token)
    {
        byte[] prefix = Encoding.ASCII.GetBytes(FormattableString.Invariant($"{bytes.Length} "));
        await stream.WriteAsync(prefix, token);
        await stream.WriteAsync(bytes, token);
        await stream.FlushAsync(token);
    }

    private void Reset()
    {
        relp = null;
        stream?.Dispose(); tcp?.Dispose(); udp?.Dispose();
        stream = null; tcp = null; udp = null;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (relp != null)
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                await relp.CloseAsync(deadline.Token);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or DeliveryFault) { }
        finally { Reset(); }
    }
}
