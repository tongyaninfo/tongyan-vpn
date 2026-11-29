using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    // macOS 导入器使用临时钥匙串；Linux 使用内存中的私钥句柄。
    private static X509KeyStorageFlags ImportFlags => X509KeyStorageFlags.Exportable | (OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
    public static X509Certificate2 CreateSelfSigned(string hostname)
    {
        using var key = RSA.Create(3072);
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(hostname);
        var request = new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(hostname, out var ip)) names.AddIpAddress(ip);
        else names.AddDnsName(hostname);
        if (hostname != "localhost") names.AddDnsName("localhost");
        if (!IPAddress.Loopback.Equals(ip)) names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null, ImportFlags);
    }

    private static string CleanTitle(string? title)
    {
        var value = title?.Trim();
        if (value is not { Length: >= 1 and <= 100 } || value.Any(char.IsControl)) throw StoreFault.Invalid("服务标题必须为 1 至 100 个可显示字符。");
        return NormalizeProductTitle(value);
    }

    // 兼容历史产品标题，匹配整个标题，避免替换管理员填写的实例名称。
    private static string NormalizeProductTitle(string title) =>
        title is "通研专线VPN" or "通研 VPN" ? "通研VPN" : title;

    private static string CleanName(string? name)
    {
        var value = name?.Trim();
        if (value is not { Length: >= 1 and <= 64 } || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')))
            throw StoreFault.Invalid("账号只能使用 1 至 64 个英文字母、数字、点、横杠或下划线。");
        return value;
    }
    private static int Port(int port) => port is >= 1 and <= 65535 ? port : throw StoreFault.Invalid("VPN 端口超出范围。");
    private const string SettingsColumns = "title,vpn_port,hostname,certificate_fingerprint,revision,client_host";
    private static ServerSettings ReadSettings(SqliteDataReader r) =>
        new(NormalizeProductTitle(r.GetString(0)), r.GetInt32(1), r.GetString(2), r.GetString(3), r.GetInt32(4))
        { ClientHost = r.GetString(5) };

    internal static string? ClientAccessAddress(string clientHost, string certificateHost, int port)
    {
        if (!string.IsNullOrEmpty(clientHost))
        {
            if (!VpnClientEndpoint.TryParse(clientHost, out var endpoint)) return null;
            // 外部端口可由端口映射单独指定。未填写时沿用 VPN 监听端口。
            return new UriBuilder(Uri.UriSchemeHttps, endpoint.Host, endpoint.Port ?? Port(port)).Uri.GetLeftPart(UriPartial.Authority);
        }
        // 通配符和默认回环证书不能为远程用户推断出接入地址；管理员可显式配置对外 Host。
        if (string.IsNullOrEmpty(certificateHost) || certificateHost.StartsWith("*.", StringComparison.Ordinal) ||
            certificateHost.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            IPAddress.TryParse(certificateHost, out var ip) && IPAddress.IsLoopback(ip)) return null;
        return new UriBuilder(Uri.UriSchemeHttps, certificateHost, Port(port)).Uri.GetLeftPart(UriPartial.Authority);
    }

    private static string NormalizeClientHost(string? value) =>
        VpnClientEndpoint.TryNormalize(value, out var normalized) ? normalized :
            throw StoreFault.Invalid("请输入具体的 VPN 接入域名或 IP，可附带端口。IPv6 带端口时须使用方括号。");

    public bool IsInitialized()
    {
        using var db = Open();
        return One(db, null, "SELECT 1 FROM settings WHERE id=1") != null;
    }

    public ServerSettings? GetSettings()
    {
        using var db = Open();
        return Rows(db, null, $"SELECT {SettingsColumns} FROM settings WHERE id=1", ReadSettings).SingleOrDefault();
    }

    private string ManagementPortPath => Path.Combine(DataDirectory, "management-listener.json");

    public ManagementPortState? ReadManagementPort()
    {
        if (!File.Exists(ManagementPortPath)) return null;
        using var stream = File.OpenRead(ManagementPortPath);
        var value = JsonSerializer.Deserialize<ManagementPortState>(stream);
        return value is { Port: >= 1 and <= 65535, Revision: >= 0 } ? value :
            throw new InvalidDataException("management-listener.json 的端口或修订号无效。");
    }

    public void WriteManagementPort(ManagementPortState value) =>
        WritePrivateFile(ManagementPortPath, JsonSerializer.SerializeToUtf8Bytes(value), replace: true);

    private string CertificatePassword(bool create)
    {
        var path = Path.Combine(DataDirectory, "certificate.wrap");
        if (create && !File.Exists(path))
        {
            WritePrivateFile(path, RandomNumberGenerator.GetBytes(32));
        }
        var key = File.ReadAllBytes(path);
        if (key.Length != 32) throw new InvalidOperationException("证书保护文件无效。");
        return Convert.ToBase64String(key);
    }

    // 同卷改名使断电或进程崩溃后的读取方只会看到完整文件；临时文件也从创建时即为 0600。
    private static void WritePrivateFile(string path, byte[] bytes, bool replace = false)
    {
        string staging = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        bool created = false;
        try
        {
            using (var file = new FileStream(staging, options))
            {
                created = true;
                file.Write(bytes);
                file.Flush(true);
            }
            File.Move(staging, path, replace);
        }
        catch
        {
            // 仅清理本次独占创建的 staging；清理受阻时仍向调用方报告最初的落盘错误。
            if (created)
            {
                try { File.Delete(staging); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
            throw;
        }
    }
    private string CertificatePath(string file)
    {
        if (file != Path.GetFileName(file) || !file.EndsWith(".pfx", StringComparison.Ordinal))
            throw new InvalidOperationException("证书文件引用无效。");
        return Path.Combine(DataDirectory, file);
    }
    private void WriteBundle(string file, X509Certificate2 leaf, string? chain = null, bool replace = false)
    {
        var collection = new X509Certificate2Collection { leaf };
        var extras = new X509Certificate2Collection();
        try
        {
            if (chain != null)
            {
                extras.ImportFromPem(chain);
                foreach (var cert in extras)
                    if (!cert.RawData.AsSpan().SequenceEqual(leaf.RawData)) collection.Add(cert);
            }
            var protection = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100000);
            // 轮换时保护文件必须已经存在，避免意外缺失时生成新密钥并破坏旧证书的可恢复性。
            var bytes = collection.ExportPkcs12(protection, CertificatePassword(create: !replace));
            WritePrivateFile(CertificatePath(file), bytes, replace);
        }
        finally { foreach (var cert in extras) cert.Dispose(); }
    }

    // 初始化之前 HTTPS 已可用。数据库写锁保护双进程的证书首次创建，重启复用相同身份。
    private T WithCertificateFile<T>(bool allowBootstrap, Func<string, T> read)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        var file = One(db, tx, "SELECT certificate_file FROM settings WHERE id=1") as string;
        if (file == null)
        {
            if (!allowBootstrap) throw new InvalidOperationException("初始化尚未完成。");
            file = "bootstrap.pfx";
            if (!File.Exists(CertificatePath(file)))
            {
                using var bootstrap = CreateSelfSigned("localhost");
                WriteBundle(file, bootstrap);
            }
        }
        // 在同一锁内取出证书，避免两个连续轮换在加载文件前复用旧文件名。
        var result = read(file);
        tx.Commit();
        return result;
    }
    private X509Certificate2Collection ReadBundle(string file) =>
        X509CertificateLoader.LoadPkcs12CollectionFromFile(CertificatePath(file), CertificatePassword(false), ImportFlags);

    public X509Certificate2 LoadServerCertificate()
    {
        var certs = WithCertificateFile(false, ReadBundle);
        var leaf = certs.Single(x => x.HasPrivateKey);
        foreach (var extra in certs.Where(x => x != leaf)) extra.Dispose();
        return leaf;
    }
    public SslStreamCertificateContext LoadServerCertificateContext(bool allowBootstrap = false) =>
        WithCertificateFile(allowBootstrap, ReadContext);

    private SslStreamCertificateContext ReadContext(string file)
    {
        var certs = ReadBundle(file);
        var leaf = certs.Single(x => x.HasPrivateKey);
        var extras = new X509Certificate2Collection();
        foreach (var extra in certs.Where(x => x != leaf)) extras.Add(extra);
        return SslStreamCertificateContext.Create(leaf, extras, offline: true);
    }

    private static string ValidateHostname(string? value)
    {
        var hostname = value?.Trim();
        if (hostname is not { Length: > 0 and <= 253 } || Uri.CheckHostName(hostname) == UriHostNameType.Unknown)
            throw StoreFault.Invalid("请输入有效的 VPN 域名或 IP。");
        return hostname;
    }

    private static X509Certificate2 ImportCertificate(string? pem, string? key, string? hostname = null)
    {
        if (pem is not { Length: > 0 and < 131072 } || key is not { Length: > 0 and < 32768 })
            throw StoreFault.Invalid("请同时提供有效的证书文件与配套私钥文件。");
        X509Certificate2? cert = null;
        try
        {
            cert = X509Certificate2.CreateFromPem(pem, key);
            var usages = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
            if (DateTime.UtcNow < cert.NotBefore.ToUniversalTime() || DateTime.UtcNow >= cert.NotAfter.ToUniversalTime() ||
                cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority) ||
                cert.Extensions.OfType<X509KeyUsageExtension>().Any(e => (e.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0) ||
                (hostname != null && !cert.MatchesHostname(hostname, allowWildcards: true, allowCommonName: false)) ||
                usages.Any(e => !e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value is "1.3.6.1.5.5.7.3.1" or "2.5.29.37.0")))
                throw StoreFault.Invalid("证书有效期、服务器用途或主机名不匹配。");
            var validated = cert;
            cert = null;
            return validated;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        { throw StoreFault.Invalid("证书文件或配套私钥文件无效。"); }
        finally { cert?.Dispose(); }
    }

    // 仅取叶证书的 SAN。CN、颁发者以及请求体附加的字段均不能决定服务地址。
    private static string CertificateHostname(X509Certificate2 leaf, string current)
    {
        static bool DnsName(string name) => name.Length is > 0 and <= 253 && Uri.CheckHostName(name) == UriHostNameType.Dns &&
            name.TrimEnd('.').Split('.').All(label => label.Length is > 0 and <= 63 &&
                char.IsAsciiLetterOrDigit(label[0]) && char.IsAsciiLetterOrDigit(label[^1]) &&
                label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
        static bool Local(string host) => host.TrimEnd('.').Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));
        const string noAddress = "证书中没有可用的 DNS 域名或 IP 地址。";
        try
        {
            var extensions = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().ToArray();
            if (extensions.Length != 1) throw StoreFault.Invalid(noAddress);
            var san = extensions[0];
            var names = san.EnumerateDnsNames().ToArray();
            var dns = names.Where(DnsName).ToArray();
            var ips = san.EnumerateIPAddresses().Select(ip => ip.ToString()).ToArray();
            // 续签优先沿用证书仍覆盖的现用地址；初始化留下的回环地址给明确的业务地址让位。
            if (!Local(current) && (DnsName(current) || IPAddress.TryParse(current, out _)) &&
                leaf.MatchesHostname(current, allowWildcards: true, allowCommonName: false)) return current;
            return dns.FirstOrDefault(n => !Local(n)) ?? ips.FirstOrDefault(n => !Local(n)) ??
                dns.FirstOrDefault() ?? ips.FirstOrDefault() ??
                names.FirstOrDefault(n => n.Length <= 253 && n.StartsWith("*.", StringComparison.Ordinal) && DnsName(n[2..])) ??
                throw StoreFault.Invalid(noAddress);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        { throw StoreFault.Invalid(noAddress); }
    }

    public ServerSettings Setup(SetupRequest input) => Setup(input, out _);

    public ServerSettings Setup(SetupRequest input, out SslStreamCertificateContext tlsContext)
    {
        var title = CleanTitle(input.Title);
        var username = CleanName(input.Username);
        int port = Port(input.VpnPort);
        var hostname = string.IsNullOrWhiteSpace(input.Hostname) ? "localhost" : ValidateHostname(input.Hostname);
        CredentialHash.ValidateInitialPassword(input.Password);
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        if (One(db, tx, "SELECT 1 FROM settings UNION ALL SELECT 1 FROM users LIMIT 1") != null)
            throw StoreFault.Conflict("系统已完成初始化。");
        bool generate = string.IsNullOrWhiteSpace(input.CertificatePem) && string.IsNullOrWhiteSpace(input.PrivateKeyPem);
        bool reuseBootstrap = hostname == "localhost" && generate && File.Exists(CertificatePath("bootstrap.pfx"));
        using var certificate = reuseBootstrap ? ReadBundle("bootstrap.pfx").Single() :
            generate ? CreateSelfSigned(hostname) : ImportCertificate(input.CertificatePem, input.PrivateKeyPem, hostname);
        var fingerprint = certificate.GetCertHashString(HashAlgorithmName.SHA256);
        var file = reuseBootstrap ? "bootstrap.pfx" : "server-" + Guid.NewGuid().ToString("N") + ".pfx";
        try
        {
            if (!reuseBootstrap) WriteBundle(file, certificate, input.CertificatePem);
            // 在封闭一次性向导前，验证持久化证书可加载进 TLS；提交后只需原子替换上下文。
            tlsContext = ReadContext(file);
        }
        catch (CryptographicException) { throw StoreFault.Invalid("HTTPS 证书链或私钥无法用于 TLS。"); }
        Run(db, tx, "INSERT INTO settings(id,title,vpn_port,hostname,certificate_fingerprint,certificate_file,revision) VALUES(1,$p0,$p1,$p2,$p3,$p4,1)", title, port, hostname, fingerprint, file);
        Run(db, tx, "INSERT INTO users(id,username,role,enabled,password_hash,revision) VALUES($p0,$p1,'Admin',1,$p2,1)", ids.NewId(), username, CredentialHash.Encode(input.Password));
        Audit(db, tx, username, "system.initialize", hostname, input.ManagementPort is int managementPort ?
            new Dictionary<string, string> { ["managementPort"] = managementPort.ToString(System.Globalization.CultureInfo.InvariantCulture) } : null);
        CommitWithActivities(tx);
        return new(title, port, hostname, fingerprint, 1);
    }

    public ServerSettings UpdateSettings(SettingsRequest input, string actor, string? sessionCookie = null)
    {
        var title = CleanTitle(input.Title); var port = Port(input.VpnPort);
        string? clientHost = input.ClientHost is null ? null : NormalizeClientHost(input.ClientHost);
        using var db = Open(); using var tx = db.BeginTransaction();
        RequireAdmin(db, tx, actor, sessionCookie, "vpn_system_update","vpn_port_configure");
        if (mcpOperation.Value is { } op)
        {
            var old = Rows(db,tx,$"SELECT {SettingsColumns} FROM settings WHERE id=1",ReadSettings).Single();
            if ((op.Tool == "vpn_system_update" && old.VpnPort != port) || (op.Tool == "vpn_port_configure" &&
                (title != old.Title || (clientHost ?? old.ClientHost) != old.ClientHost))) throw McpDenied();
        }
        CheckRevision(Run(db, tx, "UPDATE settings SET title=$p0,vpn_port=$p1,client_host=coalesce($p3,client_host),revision=revision+1 WHERE id=1 AND revision=$p2", title, port, input.Revision, clientHost));
        Audit(db, tx, actor, "settings.update", $"{title} port={port} revision={input.Revision + 1}",
            new Dictionary<string, string> { ["revision"] = (input.Revision + 1).ToString(), ["port"] = port.ToString() });
        var settings = Rows(db, tx, $"SELECT {SettingsColumns} FROM settings WHERE id=1", ReadSettings).Single();
        CommitWithActivities(tx);
        return settings;
    }

    public ServerSettings ReplaceServerCertificate(ServerCertificateRequest input, string actor, string cookie, out SslStreamCertificateContext tlsContext)
    {
        if (!input.Confirmed) throw StoreFault.Invalid("请确认更换服务证书。");
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie, "vpn_certificate_rotate");
        var active = Rows(db, tx, "SELECT certificate_file,hostname FROM settings WHERE id=1 AND revision=$p0",
            r => new { File = r.GetString(0), Hostname = r.GetString(1) }, input.Revision).SingleOrDefault();
        if (active == null) throw StoreFault.Conflict("记录已变更或不存在，请刷新后重试。");
        using var certificate = ImportCertificate(input.CertificatePem, input.PrivateKeyPem);
        var hostname = CertificateHostname(certificate, active.Hostname);
        string fingerprint = certificate.GetCertHashString(HashAlgorithmName.SHA256);
        // 两个受限的加密文件交替使用；写入或审计失败时，数据库和运行中的 TLS 仍引用原证书。
        string file = active.File == "server-a.pfx" ? "server-b.pfx" : "server-a.pfx";
        CheckRevision(Run(db, tx, "UPDATE settings SET hostname=$p0,certificate_fingerprint=$p1,certificate_file=$p2,revision=revision+1 WHERE id=1 AND revision=$p3",
            hostname, fingerprint, file, input.Revision));
        Audit(db, tx, actor, "certificate.replace", $"{hostname} SHA-256 {fingerprint}", new Dictionary<string, string>
        {
            ["fingerprint"] = fingerprint, ["expiresUtc"] = certificate.NotAfter.ToUniversalTime().ToString("O"),
            ["effectiveAt"] = "management-handshake", ["revision"] = (input.Revision + 1).ToString()
        });
        try
        {
            WriteBundle(file, certificate, input.CertificatePem, replace: true);
            tlsContext = ReadContext(file);
        }
        catch (CryptographicException) { throw StoreFault.Invalid("HTTPS 证书链或私钥无法用于 TLS。"); }
        var settings = Rows(db, tx, $"SELECT {SettingsColumns} FROM settings WHERE id=1", ReadSettings).Single();
        CommitWithActivities(tx);
        return settings;
    }
}
