namespace Tongyan.Vpn.Shared.Models;

/// <summary>地址按组的当前 CIDR 计算，成员与用户组共同标识一条配置。</summary>
public sealed record StaticIpInfo(string UserId, string Username, string GroupId, string GroupName,
    string AddressPool, string Address, int Revision);
public sealed record StaticIpRequest(string UserId, string GroupId, string Address, int Revision = 0);
public sealed record StaticIpOption(string Id, string Name, string? AddressPool = null);
public sealed record StaticIpImportRow(int Line, string Username, string GroupName, string Address);
