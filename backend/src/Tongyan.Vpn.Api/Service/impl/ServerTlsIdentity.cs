using System.Formats.Asn1;
using System.Net.Security;
using System.Security.Cryptography;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed class ServerTlsIdentity(VpnStore store)
{
    private readonly object updateLock = new();
    private SslStreamCertificateContext current = store.LoadServerCertificateContext(allowBootstrap: true);
    internal SslStreamCertificateContext Current => Volatile.Read(ref current);

    // 设置修订和展示信息必须来自同一次轮换。展示仅读取 Kestrel 已加载的叶证书公开部分。
    private ServerSettings WithCertificateInfo(ServerSettings settings)
    {
        try { return settings with { CertificateInfo = ServerCertificateDetails.Read(current.TargetCertificate) }; }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException)
        {
            // 旧证书的公开信息无法解码时仍可更换；已提交的设置用原指纹与空详情返回。
            return settings;
        }
    }

    internal ServerSettings? GetSettings()
    {
        lock (updateLock)
        {
            var settings = store.GetSettings();
            return settings == null ? null : WithCertificateInfo(settings);
        }
    }

    internal ServerSettings UpdateSettings(SettingsRequest request, string actor, string cookie)
    {
        lock (updateLock)
            return WithCertificateInfo(store.UpdateSettings(request, actor, cookie));
    }

    // 将数据库提交与本进程证书发布串行化，防止较早的请求延迟返回后覆盖较新身份。
    internal ServerSettings Initialize(SetupRequest request)
    {
        lock (updateLock)
        {
            var settings = store.Setup(request, out var installed);
            Volatile.Write(ref current, installed);
            return WithCertificateInfo(settings);
        }
    }

    internal ServerSettings Replace(ServerCertificateRequest request, string actor, string cookie)
    {
        lock (updateLock)
        {
            var settings = store.ReplaceServerCertificate(request, actor, cookie, out var installed);
            Volatile.Write(ref current, installed);
            return WithCertificateInfo(settings);
        }
    }
}
