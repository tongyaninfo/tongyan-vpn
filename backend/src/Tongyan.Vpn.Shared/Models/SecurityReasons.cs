namespace Tongyan.Vpn.Shared.Models;

public static class SecurityReasons
{
    public const string TlsHandshakeFailed = "tls_handshake_failed";
    public const string TlsHandshakeTimeout = "tls_handshake_timeout";
    public const string TlsConnectionInterrupted = "tls_connection_interrupted";
    public const string HttpInvalidRequest = "http_invalid_request";
    public const string HttpRequestTimeout = "http_request_timeout";
    public const string HttpRequestTruncated = "http_request_truncated";
    public const string UnsupportedRequest = "unsupported_request";
    public const string DownloadNotFound = "download_not_found";
    public const string VpnAuthInvalidXml = "vpn_auth_invalid_xml";
    public const string VpnAuthInvalidInput = "vpn_auth_invalid_input";
    public const string VpnAuthFailed = "vpn_auth_failed";
    public const string VpnTicketInvalid = "vpn_ticket_invalid";
    public const string CstpInvalidMtu = "cstp_invalid_mtu";
    public const string VpnGroupUnavailable = "vpn_group_unavailable";
    public const string VpnNoEnabledGroups = "vpn_no_enabled_groups";
    public const string VpnAuthRateLimited = "vpn_auth_rate_limited";
    public const string VpnAuthExchangeLimit = "vpn_auth_exchange_limit";
    public const string CstpUnsupportedAddressFamily = "cstp_unsupported_address_family";
    public const string CstpPolicyDenied = "cstp_policy_denied";
    public const string DtlsUnverifiedDatagram = "dtls_unverified_datagram";
    public const string DtlsHandshakeFailed = "dtls_handshake_failed";
    public const string DtlsHandshakeTimeout = "dtls_handshake_timeout";

    // 证书信任、协商超时、客户端断开和服务策略拒绝只供诊断，避免影响同一共享出口的正常连接。
    public static bool IsCountable(string reason) => reason is HttpInvalidRequest or UnsupportedRequest or DownloadNotFound
        or VpnAuthInvalidXml or VpnAuthInvalidInput or VpnAuthFailed or VpnTicketInvalid or CstpInvalidMtu;
}
