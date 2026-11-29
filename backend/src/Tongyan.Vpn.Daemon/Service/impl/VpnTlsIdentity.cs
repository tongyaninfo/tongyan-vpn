using System.Net.Security;
using System.Security.Cryptography;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class VpnTlsIdentity
{
    private sealed record Snapshot(int Revision, SslStreamCertificateContext Context);

    private readonly VpnStore store;
    private readonly DaemonActivities? activities;
    private readonly object reloadLock = new();
    private Snapshot current;

    internal VpnTlsIdentity(VpnStore store, DaemonActivities? activities = null)
    {
        this.store = store;
        this.activities = activities;
        try { current = Load(ReadRevision()); }
        catch
        {
            activities?.Event("vpn-cert", "cert.load.failed", 2);
            throw;
        }
    }

    internal SslStreamCertificateContext ForHandshake()
    {
        try
        {
            int revision = ReadRevision();
            var snapshot = Volatile.Read(ref current);
            if (snapshot.Revision == revision) return snapshot.Context;
            lock (reloadLock)
            {
                // 轮换也可能只更换中间链。按提交修订判断，并让排队的握手使用最新结果。
                revision = ReadRevision();
                if (current.Revision != revision) Volatile.Write(ref current, Load(revision));
                return current.Context;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // 保留原上下文供进行中的握手使用。本次失败关闭连接，下次握手重新核对。
            activities?.Repeated("vpn-cert", "cert.load.failed", 3, "handshake-reload");
            throw;
        }
    }

    private int ReadRevision() => store.GetSettings()?.Revision ?? throw new InvalidOperationException("缺少服务证书设置。");

    private Snapshot Load(int revision)
    {
        // 先读修订，再在存储事务内加载当前槽。若期间又发生提交，下次握手会再核对一次。
        var context = store.LoadServerCertificateContext();
        activities?.Event("vpn-cert", "cert.loaded", 5,
            ("fingerprint", context.TargetCertificate.GetCertHashString(HashAlgorithmName.SHA256)));
        return new(revision, context);
    }
}
