namespace Tongyan.Vpn.Shared.Models;

/// <summary>运行概览使用的VPN 服务端落点，不公开解析所用的 IP 地址。</summary>
public sealed record ServerMapLocation(string Status, double? Latitude = null, double? Longitude = null,
    string? Label = null, string? Source = null, DateTimeOffset? UpdatedAtUtc = null, bool Stale = false);
