using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

/// <summary>同一数据目录只有一个管理面可发送和修改目标，避免双实例从同一批出站记录重复取件。</summary>
internal sealed class ApiInstanceLock(VpnStore store) : IHostedService, IDisposable
{
    private FileStream? owner;

    public Task StartAsync(CancellationToken token)
    {
        try
        {
            owner = new FileStream(Path.Combine(store.DataDirectory, "api.lock"),
                FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException error)
        {
            throw new InvalidOperationException("无法取得管理进程锁，请确认数据目录可写且只有一个管理实例。", error);
        }
        // 取得独占锁后才能清理意外中止的上传，此时还没有接收新的管理请求。
        store.RecoverClientDownloadFiles();
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken token) { Dispose(); return Task.CompletedTask; }
    public void Dispose() => Interlocked.Exchange(ref owner, null)?.Dispose();
}
