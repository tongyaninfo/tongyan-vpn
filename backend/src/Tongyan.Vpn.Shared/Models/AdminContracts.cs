namespace Tongyan.Vpn.Shared.Models;

public sealed record ApiResult<T>(bool Success, string Code, string Message, T? Data);
public sealed record Page<T>(IReadOnlyList<T> Items, long Total,
    [property: System.Text.Json.Serialization.JsonPropertyName("page")] int PageNumber, int PageSize);

public sealed record SetupRequest(string Title, int VpnPort, string Username, string Password,
    string? Hostname = null, string? CertificatePem = null, string? PrivateKeyPem = null)
{
    public int? ManagementPort { get; init; }

    // JSON 省略端口时取 443，显式传入的零值仍须经过端口校验。
    [System.Text.Json.Serialization.JsonConstructor]
    public SetupRequest(string title, string username, string password, int vpnPort = 443,
        string? hostname = null, string? certificatePem = null, string? privateKeyPem = null)
        : this(title, vpnPort, username, password, hostname, certificatePem, privateKeyPem) { }
}
public sealed record ServerSettings(string Title, int VpnPort, string Hostname, string CertificateFingerprint, int Revision)
{
    public string ClientHost { get; init; } = "";
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public int? ManagementPort { get; init; }
    // 管理面从当前 HTTPS 叶证书补全展示信息；存储与数据面无需加载证书即可读取设置。
    public ServerCertificateInfo? CertificateInfo { get; init; }
}
public sealed record CertificateName(IReadOnlyList<string> CommonName, IReadOnlyList<string> Organization,
    IReadOnlyList<string> OrganizationalUnit);
public sealed record ServerCertificateInfo(CertificateName Subject, CertificateName Issuer, DateTime NotBefore,
    DateTime NotAfter, string CertificateSha256, string PublicKeySha256);
public sealed record SettingsRequest(string Title, int VpnPort, int Revision, string? ClientHost = null);
public sealed record ApplyVpnListenerRequest(int Revision);
public sealed record VpnListenerStatus(int ManagementPort, int ConfiguredPort, int? ListeningPort, string State, int Revision);
public sealed record ManagementListenerRequest(int Port, int Revision, bool Confirmed);
public sealed record ManagementListenerStatus(int ConfiguredPort, int ListeningPort, int Revision);
public sealed record ManagementPortState(int Port, int Revision);
public sealed record ServerCertificateRequest(string CertificatePem, string PrivateKeyPem, int Revision, bool Confirmed)
{
    // 避免诊断代码调用记录的默认 ToString 时输出 PEM 材料。
    public override string ToString() => nameof(ServerCertificateRequest);
}
public sealed record LoginRequest(string Username, string Password);
public sealed record AdminIdentity(string Id, string Username, string Role, string CsrfToken);
public sealed record UserInfo(string Id, string Username, string Role, bool Enabled, string[] GroupIds, int Revision,
    string? LastVpnLoginIp = null, DateTimeOffset? LastVpnLoginUtc = null, bool AllowMultiLogin = true,
    string? Email = null, bool EmailNotificationQueued = false, string? EmailNotificationStatus = null)
{
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? EmailNotificationId { get; init; }
    public bool AllowIntraGroupAccess { get; init; } = true;
    public bool AllowCrossGroupAccess { get; init; } = true;
}
public sealed record UserRequest(string Username, string Role, bool Enabled, string[] GroupIds, string? Password = null,
    int Revision = 0, string? Reason = null, bool Confirmed = false,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    bool? AllowMultiLogin = null)
{
    // 旧管理台省略字段时沿用原邮箱。显式提交 null 或空字符串表示清空。
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Email { get; init => field = value ?? ""; }
    // 旧客户端省略互访设置时，编辑沿用已存值，新建采用默认开启。
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public bool? AllowIntraGroupAccess { get; init; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public bool? AllowCrossGroupAccess { get; init; }

    // 只对本次保存有效。旧 API 调用方未主动请求发信时不会产生外部投递。
    public bool SendEmail { get; init; }
    public override string ToString() => nameof(UserRequest);
}
public sealed record GroupInfo(string Id, string Name, string AddressPool, string[] Dns, string[] ExcludedRoutes, string[] AllowedNetworks, int SessionTimeoutMinutes,
    bool FullTunnel, int Mtu, bool Enabled, int Revision)
{
    public string WelcomeBanner { get; init; } = "";
    public bool AllowIntraGroupAccess { get; init; } = true;
    // 保留 v1 响应字段，旧管理台也只会读到同一份有效网段。
    public string[] Routes => AllowedNetworks;
}
public sealed record GroupRequest(string Name, string AddressPool, string[] Dns, string[] ExcludedRoutes, string[] AllowedNetworks, int SessionTimeoutMinutes,
    bool FullTunnel, int Mtu, bool Enabled, int Revision = 0)
{
    // 旧管理台省略此字段时保留原值。显式提交 null 或空字符串都表示清空字幕。
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? WelcomeBanner { get; init => field = value ?? ""; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public bool? AllowIntraGroupAccess { get; init; }

    // 仅用于兼容旧管理台的双字段请求。新版只提交 AllowedNetworks。
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string[]? Routes { get; init; }
}
public sealed record VpnIdentity(string UserId, string Username, GroupInfo Group, int UserRevision = 0)
{
    public bool AllowMultiLogin { get; init; } = true;
    public bool AllowIntraGroupAccess { get; init; } = true;
    public bool AllowCrossGroupAccess { get; init; } = true;
    // 只在 CONNECT 复核时装载所选组的预留地址。短时认证票据不持有整组的地址集合。
    public uint? StaticIpv4Address { get; init; }
    public IReadOnlySet<uint> ReservedIpv4Addresses { get; init; } = System.Collections.Frozen.FrozenSet<uint>.Empty;
    // 认证快照中附带其他启用组的池，供 CONNECT 生成拆分路由，实际互访仍须逐对授权。
    public string[] OtherGroupAddressPools { get; init; } = [];
}
public sealed record VpnPeerAccess(int UserRevision, bool GroupAllowsIntraGroupAccess, bool AllowIntraGroupAccess, bool AllowCrossGroupAccess);
public sealed record AuditEntry(string Id, DateTimeOffset OccurredUtc, string Actor, string Action, string Target);
public sealed record DisconnectRequest(string Reason, bool Confirmed);
public sealed record HistoryEntry(string Id, string UserId, string Username, string GroupName, string Address,
    string RemoteAddress, DateTimeOffset StartedAt, long BytesReceived, long BytesSent, DateTimeOffset? EndedAt, string? Reason);
