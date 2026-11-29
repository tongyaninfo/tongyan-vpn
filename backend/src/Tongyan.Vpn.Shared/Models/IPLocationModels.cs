namespace Tongyan.Vpn.Shared.Models;

/// <summary>归属地只使用供应方实际返回的字段，不根据语言或地址猜测行政区。</summary>
public sealed record IPLocationResult(
    string Ip, string Status, string DisplayName = "", string Country = "", string Province = "",
    string City = "", string District = "", string Isp = "", double? Latitude = null, double? Longitude = null,
    string? Source = null, string? Version = null);

public sealed record IPLocationBatchRequest(string?[]? Ips);
public sealed record IPLocationSettingsInput(bool Enabled, string Protocol, string Host, int Port, string Database,
    double TimeoutSeconds, long? Revision);
public sealed record IPLocationBatchResult(bool Enabled, IReadOnlyList<IPLocationResult> Items);

public sealed record IPLocationSettings(bool Enabled = false, string Protocol = "https",
    string Host = "ip.tongyaninfo.com", int Port = 443, string Database = "CZ88",
    double TimeoutSeconds = 2, long Revision = 1);
