using System.Buffers;
using System.Globalization;
using Microsoft.Data.Sqlite;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using static Tongyan.Vpn.Shared.Models.SecurityReasons;

namespace Tongyan.Vpn.Daemon.Workers;

internal sealed class VpnEndpoint(ServerSettings settings, Func<string[]> getGroups,
    Func<string, string, string?, string, VpnIdentity?> authenticate,
    Func<string, string, VpnIdentity?> validateAccess, ITunnelDevice device, TunnelRegistry registry,
    DaemonActivities? activities = null, Func<string?>? readPageTitle = null,
    Func<ClientDownloadSettings>? readClientDownloads = null, Func<string, Stream?>? openClientDownload = null,
    Func<TunnelConnection, CancellationToken, Task<bool>>? prepareNetwork = null, bool batchTlsRecords = false,
    TlsWriterTrial? writerTrial = null, SecurityAdmission? security = null)
{
    private readonly AccessTickets tickets = new(TimeProvider.System);
    internal const int MaxConcurrentDownloads = 8;
    private readonly SemaphoreSlim downloads = new(MaxConcurrentDownloads, MaxConcurrentDownloads);
    // 目录与安装包分别判断恢复。最多记住最近 12 个故障包（清单上限），文件名只留在进程内。
    private readonly LinkedList<string> failedDownloads = new();
    private bool downloadCatalogFailed;

    internal async Task ServeAsync(Socket socket, Func<SslStreamCertificateContext> getCertificate, CancellationToken host, Action? established = null)
    {
        using var network = new NetworkStream(socket, ownsSocket: true);
        // 公网监听直接接收 TCP，不接受请求头声明的来源。映射地址与普通 IPv4 共用身份。
        string source = socket.RemoteEndPoint is IPEndPoint peer ? SecurityIpAddress.Normalize(peer.Address) : "unknown";
        await ServeTlsAsync(network, source, getCertificate, host, established);
    }

    internal async Task ServeTlsAsync(Stream transport, string source, Func<SslStreamCertificateContext> getCertificate, CancellationToken host, Action? established = null)
    {
        // 拦截发生在任何 TLS 字节、证书读取及请求处理之前。已封连接不再进入异常写入队列。
        if (security?.IsBlocked(source) == true) return;
        var wire = batchTlsRecords ? new TlsRecordBatchStream(transport) : null;
        await using var tls = new SslStream((Stream?)wire ?? transport);
        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(host);
        handshake.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            // 收到 ClientHello 时选择证书，轮换前已接受的空闲 TCP 连接也能使用新证书。
            await tls.AuthenticateAsServerAsync((_, _, _, _) => ValueTask.FromResult(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = getCertificate(),
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                AllowRenegotiation = false
            }), null, handshake.Token);
        }
        catch (Exception ex) when (!host.IsCancellationRequested && ex is AuthenticationException or IOException or OperationCanceledException)
        {
            activities?.Repeated("vpn-protocol", "protocol.rejected", 4,
                ex is OperationCanceledException ? "tls-timeout" : "tls-handshake");
            // 证书不受信、协议版本不兼容和连接重置都可能出现在合法客户端，不触发自动封禁。
            security?.Record(source, "vpn-tls", ex switch
            {
                OperationCanceledException => TlsHandshakeTimeout,
                IOException => TlsConnectionInterrupted,
                _ => TlsHandshakeFailed
            });
            throw;
        }
        activities?.Event("vpn-protocol", "protocol.tls.negotiated", 7, ("protocol", tls.SslProtocol.ToString()));
        // 协议中的 SHA-1 指纹标识本次握手的叶证书，仅用于客户端配置。证书信任由 TLS 校验。
        var serverCertHash = tls.LocalCertificate!.GetCertHashString(HashAlgorithmName.SHA1);
        await ServeAuthenticatedAsync(tls, tls, source, host, serverCertHash, established,
            tls.SslProtocol == SslProtocols.Tls12 ? wire : null);
    }

    internal async Task ServeAuthenticatedAsync(Stream input, Stream output, string source, CancellationToken host,
        string? serverCertHash = null, Action? established = null, TlsRecordBatchStream? tlsBatches = null)
    {
        // 只读缓冲，写方向直达 TLS；保留提前收到的 CONNECT/首帧，避免切换协议时丢字节。
        using var reader = new BufferedStream(input, 8192);
        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(host);
        handshake.CancelAfter(TimeSpan.FromSeconds(90));
        bool formReported = false;
        string? rawTarget = null;
        Action<string>? captureTarget = security == null ? null : target => rawTarget = target;
        void Report(string reason) => security?.Record(source, "vpn-http", reason, rawTarget);
        for (int attempt = 0; attempt < 8; attempt++)
        {
            rawTarget = null;
            TunnelHttpRequest request;
            try { request = await TunnelHttpRequest.ReadAsync(reader, handshake.Token, captureTarget); }
            catch (InvalidDataException)
            {
                activities?.Repeated("vpn-protocol", "protocol.rejected", 4, "invalid-http");
                Report(HttpInvalidRequest);
                throw;
            }
            catch (EndOfStreamException)
            {
                // 协商结束后正常关闭不会留下新的请求；已经收到目标才观察不完整的请求。
                if (rawTarget != null) Report(HttpRequestTruncated);
                throw;
            }
            catch (OperationCanceledException) when (!host.IsCancellationRequested)
            {
                activities?.Repeated("vpn-protocol", "protocol.rejected", 4, "auth-timeout");
                Report(HttpRequestTimeout);
                throw;
            }
            using var requestLifetime = request;
            // 接受 TCP 后可能已产生封禁。已打开的认证长连接也应拦截下一条请求。
            if (security?.IsBlocked(source) == true)
            {
                await SendAsync(output, "403 Forbidden", "", "", handshake.Token, close: true);
                return;
            }
            if (request.Method == "CONNECT" && request.Target == "/CSCOSSLC/tunnel")
            {
                await ConnectAsync(request, source, reader, output, host, handshake.Token, established, tlsBatches, rawTarget);
                return;
            }

            if (request.IsBrowserHomeRequest())
            {
                var page = VpnLandingPage.Render(readPageTitle?.Invoke() ?? settings.Title,
                    readClientDownloads?.Invoke() ?? ClientDownloadDefaults.Create());
                await SendAsync(output, "200 OK", page, VpnLandingPage.Headers, handshake.Token, close: true, contentType: "text/html");
                return;
            }

            if (request.Method == "GET" && VpnLandingPage.GetImage(request.Target) is { } image)
            {
                await SendBytesAsync(output, "200 OK", image.Bytes, "X-Content-Type-Options: nosniff\r\n",
                    handshake.Token, true, image.ContentType);
                return;
            }

            if (request.Method is "GET" or "HEAD" && request.GetSharedFileName() is { } fileName)
            {
                await SendDownloadAsync(output, fileName, request.Method == "HEAD", host, handshake.Token, established, source, rawTarget);
                return;
            }

            if (request.Target is not ("/" or "/auth") || request.Method is not ("POST" or "GET"))
            {
                activities?.Repeated("vpn-protocol", "protocol.rejected", 4, "unsupported-request");
                Report(UnsupportedRequest);
                await SendAsync(output, "404 Not Found", "", "", handshake.Token, close: true);
                return;
            }
            bool close = request.Headers.TryGetValue("Connection", out var connection) &&
                string.Equals(connection, "close", StringComparison.OrdinalIgnoreCase);
            AuthForm form = new() { IsGroupRefresh = true };
            if (request.Method == "POST" && !AuthXml.TryRead(request.Body, out form))
            {
                activities?.Repeated("vpn-protocol", "protocol.rejected", 4, "invalid-xml");
                Report(VpnAuthInvalidXml);
                await SendAsync(output, "400 Bad Request", "", "", handshake.Token, close: true);
                return;
            }
            // HTTP 标志为 1 表示可协商聚合认证。实际 XML 版本由客户端另行声明。
            bool aggregate = request.Headers.GetValueOrDefault("X-Aggregate-Auth") == "1";
            bool aggregateV2 = aggregate && form.RequestsAggregateV2;
            if (!formReported)
            {
                activities?.Event("vpn-protocol", "protocol.form.negotiated", 7, ("reasonCode", aggregateV2 ? "aggregate-v2" : "simple"));
                formReported = true;
            }
            string headers = aggregate ? "X-Aggregate-Auth: 1\r\n" : "";
            string[] groups = getGroups();
            if (groups.Length == 0)
            {
                activities?.Repeated("vpn-policy", "policy.admission.denied", 4, "no-enabled-groups");
                Report(VpnNoEnabledGroups);
                string unavailable = AuthXml.Challenge(settings.Title, groups, "No VPN groups are available.", aggregateV2: aggregateV2);
                await SendAsync(output, "503 Service Unavailable", unavailable, headers, handshake.Token, close: true);
                return;
            }
            string response;
            string status = "200 OK";
            bool listed = groups.Contains(form.Group, StringComparer.Ordinal);
            if (form.IsGroupRefresh)
            {
                var error = form.Group.Length > 0 && !listed ? "Select an available VPN group." : null;
                if (error != null)
                {
                    activities?.Repeated("vpn-auth", "auth.group.denied", 4, "unavailable-group");
                    Report(VpnGroupUnavailable);
                }
                response = AuthXml.Challenge(settings.Title, groups, error, form.Group, aggregateV2);
            }
            else
            {
                // 简单 XML 客户端可省略组，仓储仅在该账号恰有一个启用成员组时才授权。
                bool canAuthenticate = listed || (!aggregateV2 && form.Group.Length == 0);
                bool invalidInput = canAuthenticate && VpnStore.InvalidCredentialInput(form.Username, form.Password);
                if (!canAuthenticate) activities?.Repeated("vpn-auth", "auth.group.denied", 4, "unavailable-group");
                else if (invalidInput)
                    activities?.Repeated("vpn-auth", "auth.input.denied", 4, "invalid-credential-length");
                VpnIdentity? identity;
                try { identity = canAuthenticate ? authenticate(form.Username, form.Password, form.Group, source) : null; }
                catch (StoreFault ex) when (ex.Status == 429)
                {
                    activities?.Repeated("vpn-auth", "auth.rate.limited", 4, ex.Code);
                    Report(VpnAuthRateLimited);
                    await SendAsync(output, "429 Too Many Requests", "", headers, handshake.Token, close: true);
                    return;
                }
                if (identity == null)
                {
                    Report(!canAuthenticate ? VpnGroupUnavailable : invalidInput ? VpnAuthInvalidInput : VpnAuthFailed);
                    // 聚合认证通过新的 auth-request 让用户重试。简单 XML 保留 401 及可重新提交的表单。
                    if (!aggregateV2) status = "401 Unauthorized";
                    response = AuthXml.Challenge(settings.Title, groups, "Authentication failed.", form.Group, aggregateV2);
                }
                else
                {
                    string? ticket = tickets.Issue(identity, source);
                    if (ticket == null)
                    {
                        activities?.Repeated("vpn-auth", "auth.ticket.full", 4, "ticket-capacity");
                        await SendAsync(output, "503 Service Unavailable", "", headers, handshake.Token, close: true);
                        return;
                    }
                    // 协议中的十进制会话编号仅用于标识本次交互，建立隧道还须校验独立签发的短时票据。
                    string? sessionId = aggregateV2 ? RandomNumberGenerator.GetInt32(1, int.MaxValue).ToString(CultureInfo.InvariantCulture) : null;
                    response = AuthXml.Complete(settings.Title, ticket, sessionId, serverCertHash,
                        identity.Group.WelcomeBanner, request.Headers.GetValueOrDefault("User-Agent"));
                    headers += $"Set-Cookie: webvpn={ticket}; Path=/; Secure; HttpOnly\r\n";
                }
            }
            await SendAsync(output, status, response, headers, handshake.Token, close);
            if (close) return;
        }
        activities?.Repeated("vpn-protocol", "protocol.rejected", 4, "auth-exchange-limit");
        // 这是整个会话的保护上限，最后一个认证请求可能已经单独计入异常。
        Report(VpnAuthExchangeLimit);
    }

    private async Task SendDownloadAsync(Stream output, string name, bool headOnly, CancellationToken host,
        CancellationToken handshake, Action? established, string source, string? rawTarget)
    {
        if (!downloads.Wait(0))
        {
            activities?.Repeated("vpn-daemon", "download.capacity", 4, "download-capacity");
            await SendAsync(output, "503 Service Unavailable", "", "Retry-After: 5\r\n", handshake, close: true);
            return;
        }
        Stream? file = null;
        try
        {
            long length;
            try
            {
                file = openClientDownload?.Invoke(name);
                length = file?.Length ?? 0;
                ReportDownloadSource(null, failed: false);
            }
            catch (Exception ex) when (ex is StoreFault { Status: 503 } or IOException or UnauthorizedAccessException or SqliteException)
            {
                ReportDownloadSource(ex is SqliteException ? null : name, failed: true);
                await SendAsync(output, "503 Service Unavailable", "", "", handshake, close: true);
                return;
            }
            if (file == null)
            {
                security?.Record(source, "vpn-http", DownloadNotFound, rawTarget);
                await SendAsync(output, "404 Not Found", "", "", handshake, close: true);
                return;
            }
            // 大文件传输占用独立名额并归还握手名额。客户端中断或停机同样释放文件和下载名额。
            established?.Invoke();
            using var transfer = CancellationTokenSource.CreateLinkedTokenSource(host);
            transfer.CancelAfter(TimeSpan.FromMinutes(30));
            await SendHeadersAsync(output, "200 OK", length, DownloadHeaders(name), transfer.Token, true, "application/octet-stream");
            if (headOnly) return;
            // 来源读失败与客户端写中断分开处理。已发出 200 时只能关闭截断的响应。
            byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
            try
            {
                while (length > 0)
                {
                    int count;
                    try
                    {
                        count = await file.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length)), transfer.Token);
                        if (count == 0) throw new EndOfStreamException();
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        ReportDownloadSource(name, failed: true);
                        return;
                    }
                    await output.WriteAsync(buffer.AsMemory(0, count), transfer.Token);
                    length -= count;
                }
                await output.FlushAsync(transfer.Token);
                ReportDownloadSource(name, failed: false);
                activities?.Repeated("vpn-daemon", "download.completed", 6, "body-written");
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }
        finally
        {
            try { file?.Dispose(); }
            finally { downloads.Release(); }
        }
    }

    private void ReportDownloadSource(string? name, bool failed)
    {
        if (activities == null) return;
        lock (failedDownloads)
        {
            bool previous;
            if (name == null)
            {
                previous = downloadCatalogFailed;
                downloadCatalogFailed = failed;
            }
            else
            {
                previous = failedDownloads.Remove(name);
                if (failed)
                {
                    if (failedDownloads.Count == 12) failedDownloads.RemoveFirst();
                    failedDownloads.AddLast(name);
                }
            }
            string reason = name == null ? "catalog" : "file";
            if (failed) activities.Repeated("vpn-storage", "download.source.failed", 3, reason);
            else if (previous) activities.Event("vpn-storage", "download.source.recovered", 5, ("reasonCode", reason));
        }
    }

    private static string DownloadHeaders(string name)
    {
        // filename 给旧客户端使用。限制为安全 ASCII，避免引号、分号或字面 % 被误解为头参数或转义。
        string fallback = new(name.Select(c => char.IsAsciiLetterOrDigit(c) || c is ' ' or '.' or '-' or '_' or '+' or '(' or ')'
            ? c : '_').ToArray());
        if (!Path.GetFileNameWithoutExtension(fallback).Any(char.IsAsciiLetterOrDigit))
            fallback = "download" + Path.GetExtension(fallback);

        // filename* 使用原始文件名的 UTF-8 字节，只编码一次。GET 和 HEAD 共用同一附件响应头。
        return $"Content-Disposition: attachment; filename=\"{fallback}\"; filename*=UTF-8''{Uri.EscapeDataString(name)}\r\n" +
            "X-Content-Type-Options: nosniff\r\n";
    }

    private async Task ConnectAsync(TunnelHttpRequest request, string source, Stream reader, Stream writer,
        CancellationToken host, CancellationToken handshake, Action? established, TlsRecordBatchStream? tlsBatches, string? rawTarget)
    {
        void Report(string reason) => security?.Record(source, "cstp", reason, rawTarget);
        var ticket = tickets.Consume(request.WebVpnCookie(), source);
        var identity = ticket == null ? null : validateAccess(ticket.UserId, ticket.Group.Name);
        if (identity == null || ticket == null || identity.UserRevision != ticket.UserRevision ||
            identity.Group.Id != ticket.Group.Id || identity.Group.Revision != ticket.Group.Revision)
        {
            activities?.Repeated("vpn-auth", "auth.ticket.denied", 4, "invalid-or-revoked");
            Report(VpnTicketInvalid);
            await SendAsync(writer, "401 Unauthorized", "", "", handshake, close: true);
            return;
        }
        if (request.Headers.TryGetValue("X-CSTP-Address-Type", out var addressTypes) &&
            !addressTypes.Split(',', StringSplitOptions.TrimEntries).Contains("IPv4", StringComparer.OrdinalIgnoreCase))
        {
            activities?.Repeated("vpn-protocol", "protocol.rejected", 4, "unsupported-address-family");
            Report(CstpUnsupportedAddressFamily);
            await SendAsync(writer, "406 Not Acceptable", "", "", handshake, close: true);
            return;
        }
        if (request.Headers.TryGetValue("X-CSTP-MTU", out var mtuHeader))
        {
            if (!int.TryParse(mtuHeader, NumberStyles.None, CultureInfo.InvariantCulture, out int requested) || requested < 576)
            {
                activities?.Repeated("vpn-protocol", "protocol.rejected", 4, "invalid-mtu");
                Report(CstpInvalidMtu);
                await SendAsync(writer, "400 Bad Request", "", "", handshake, close: true);
                return;
            }
            identity = identity with { Group = identity.Group with { Mtu = Math.Min(identity.Group.Mtu, requested) } };
        }
        TunnelConnection? connection;
        TunnelAdmission admission;
        try { connection = StartWithCurrentReservations(identity, source, out admission); }
        catch (StoreFault ex) when (ex.Code == "ACCOUNT_ALREADY_CONNECTED")
        {
            activities?.Repeated("vpn-policy", "policy.admission.denied", 4, "account-already-connected");
            await SendAsync(writer, "409 Conflict", "", "X-Reason: Account already connected\r\n", handshake, close: true);
            return;
        }
        catch (StoreFault)
        {
            activities?.Repeated("vpn-pool", "lease.admission.conflict", 4, "lease-or-policy-changed");
            await SendAsync(writer, "409 Conflict", "", "", handshake, close: true);
            return;
        }
        if (connection == null)
        {
            if (admission != TunnelAdmission.PoolExhausted)
                activities?.Repeated("vpn-policy", "policy.admission.denied", 4, admission.ToString());
            if (admission == TunnelAdmission.PolicyDenied) Report(CstpPolicyDenied);
            var (status, reason) = admission switch
            {
                TunnelAdmission.PolicyDenied => ("403 Forbidden", "Group policy denied access"),
                TunnelAdmission.PoolExhausted => ("503 Service Unavailable", "Address pool exhausted"),
                TunnelAdmission.StaticAddressBusy => ("409 Conflict", "Static address in use"),
                TunnelAdmission.AccountAlreadyConnected => ("409 Conflict", "Account already connected"),
                _ => ("503 Service Unavailable", "Server unavailable")
            };
            await SendAsync(writer, status, "", $"X-Reason: {reason}\r\n", handshake, close: true);
            return;
        }
        // 入池完成即可释放整组的预留集合，长时间运行的隧道只需要自己的地址与路由策略。
        identity = null;
        bool connected = false;
        try
        {
            // 已登记租约才能纳入旧策略的 /32 保护。托管规则未就绪时走已有释放和会话审计流程。
            if (prepareNetwork != null && !await prepareNetwork(connection, handshake))
            {
                connection.SetReason("managed-network-unavailable");
                await SendAsync(writer, "503 Service Unavailable", "", "X-Reason: Network unavailable\r\n", handshake, close: true);
                return;
            }
            await using var dtls = DtlsTrialChannel.TryOpen(source, settings.VpnPort, request, connection, registry, device, host, security);
            // 未启用或不符合试验条件时也在进入长期 CSTP 循环前释放协商材料。
            request.Dispose();
            await writer.WriteAsync(ConnectHeaders(connection, dtls?.Headers), handshake);
            connected = true;
            registry.ConfirmConnected(connection, tunReadBackpressureEligible: dtls == null && tlsBatches?.TransportSocket != null);
            Volatile.Write(ref connection.DtlsTrial, dtls);
            writerTrial?.Connected(connection, dtls == null ? tlsBatches?.TransportSocket : null, dtls == null ? tlsBatches : null);
            dtls?.Start();
            established?.Invoke();
            activities?.Event("vpn-protocol", "protocol.cstp.negotiated", 7,
                ("sessionId", connection.Info.Id), ("mtu", connection.Group.Mtu.ToString(CultureInfo.InvariantCulture)));
            activities?.Event("vpn-session", "session.connected", 6, ("sessionId", connection.Info.Id),
                ("userId", connection.Info.UserId), ("groupId", connection.Group.Id),
                ("policyRevision", connection.Group.Revision.ToString(CultureInfo.InvariantCulture)));
            await CstpTransfer.RunAsync(reader, writer, device, connection, registry, host, tlsBatches: tlsBatches, dtls: dtls,
                tlsWriterTrial: writerTrial != null && dtls == null && tlsBatches?.TransportSocket != null);
        }
        catch (IOException)
        {
            if (connected) connection.SetReason("connection-closed");
            throw;
        }
        finally
        {
            if (connected) writerTrial?.Disconnected(connection);
            if (!connected) connection.SetReason("connect-response-incomplete");
            await registry.FinishAsync(connection);
        }
    }

    private TunnelConnection? StartWithCurrentReservations(VpnIdentity identity, string source, out TunnelAdmission admission)
    {
        try { return registry.Start(identity, source, out admission, waitForConnect: true); }
        catch (StoreFault ex) when (ex.Code == "STATIC_IP_CHANGED")
        {
            // 配置更改刚好落在复核与写租约之间时，仅重试一次。保留已协商的 MTU，原票据的组和认证修订仍须有效。
            var latest = validateAccess(identity.UserId, identity.Group.Name);
            if (latest == null || latest.UserRevision != identity.UserRevision ||
                latest.Group.Id != identity.Group.Id || latest.Group.Revision != identity.Group.Revision) throw;
            latest = latest with { Group = latest.Group with { Mtu = identity.Group.Mtu } };
            return registry.Start(latest, source, out admission, waitForConnect: true);
        }
    }

    internal static byte[] ConnectHeaders(TunnelConnection connection, string? dtlsHeaders = null)
    {
        var group = connection.Group;
        var headers = new StringBuilder("HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\n");
        void Header(string name, string value) => headers.Append(name).Append(": ").Append(value).Append("\r\n");
        Header("X-CSTP-Address", connection.Info.Address);
        Header("X-CSTP-Netmask", connection.Netmask);
        Header("X-CSTP-MTU", group.Mtu.ToString(CultureInfo.InvariantCulture));
        Header("X-CSTP-DPD", "30");
        Header("X-CSTP-Keepalive", "20");
        Header("X-CSTP-Idle-Timeout", "1800");
        Header("X-CSTP-Session-Timeout", (group.SessionTimeoutMinutes * 60).ToString(CultureInfo.InvariantCulture));
        foreach (string dns in group.Dns) Header("X-CSTP-DNS", dns);
        foreach (string network in connection.PeerPolicy.SplitIncludes) Header("X-CSTP-Split-Include", FormatRoute(network));
        foreach (string route in group.ExcludedRoutes) Header("X-CSTP-Split-Exclude", FormatRoute(route));
        headers.Append(dtlsHeaders).Append("\r\n");
        return Encoding.ASCII.GetBytes(headers.ToString());
    }

    private static string FormatRoute(string cidr)
    {
        // 地址池要求能分配主机，路由可为 /0 或 /32，应单独格式化。
        var parts = cidr.Split('/');
        int prefix = int.Parse(parts[1], CultureInfo.InvariantCulture);
        uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        return $"{parts[0]}/{mask >> 24}.{(mask >> 16) & 255}.{(mask >> 8) & 255}.{mask & 255}";
    }

    private static Task SendAsync(Stream writer, string status, string body, string extra,
        CancellationToken token, bool close = false, string contentType = "text/xml") =>
        SendBytesAsync(writer, status, Encoding.UTF8.GetBytes(body), extra, token, close, contentType + "; charset=utf-8");

    private static async Task SendBytesAsync(Stream writer, string status, byte[] bytes, string extra,
        CancellationToken token, bool close, string contentType)
    {
        await SendHeadersAsync(writer, status, bytes.Length, extra, token, close, contentType);
        if (bytes.Length > 0) await writer.WriteAsync(bytes, token);
    }

    private static ValueTask SendHeadersAsync(Stream writer, string status, long length, string extra,
        CancellationToken token, bool close, string contentType)
    {
        string header = $"HTTP/1.1 {status}\r\nContent-Type: {contentType}\r\n" +
            $"Cache-Control: no-store\r\nContent-Length: {length.ToString(CultureInfo.InvariantCulture)}\r\n{extra}" +
            $"Connection: {(close ? "close" : "keep-alive")}\r\n\r\n";
        return writer.WriteAsync(Encoding.ASCII.GetBytes(header), token);
    }
}
