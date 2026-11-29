namespace Tongyan.Vpn.Api.Models;

internal sealed record OverviewClientMap(DateTimeOffset SampledAt, OverviewClientMapItem[] Items);

internal sealed record OverviewClientMapItem(string Id, string Name, string SourceIp, string UserId,
    string GroupName, string Address, DateTimeOffset StartedAt, double? UploadBitsPerSecond, double? DownloadBitsPerSecond);
