using System.Runtime.InteropServices;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Storage.Service.impl;

if (!OperatingSystem.IsLinux())
{
    Console.Error.WriteLine("VPN data plane requires Linux x64/arm64.");
    return 1;
}
using var shutdown = new CancellationTokenSource();
using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, ctx =>
{
    ctx.Cancel = true;
    shutdown.Cancel();
});
Console.CancelKeyPress += (_, e) => { e.Cancel = true; shutdown.Cancel(); };
try
{
    string tunName = TunNameSettings.StartName();
    if (args is ["--check-tun"])
    {
        // systemd 用实际服务账号测试附加权限，首次向导完成前即可发现设备或权限错误。
        try { using var tun = LinuxTunDevice.Open(tunName); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Console.Error.WriteLine($"VPN TUN preflight failed. {ex.Message}");
            return 1;
        }
        return 0;
    }
    string directory = Tongyan.Vpn.Shared.Common.VpnPaths.DataDirectory;
    if (args is ["--release-managed-network"])
    {
        // 离线清理与服务使用同一进程锁和 WorkerId，避免同活动对账器争用路由或审计编号。
        using var owner = new FileStream(Path.Combine(directory, "daemon.lock"), FileMode.Open,
            FileAccess.Write, FileShare.None);
        var store = new VpnStore(directory, workerId: 2);
        var network = new LinuxManagedNetwork(tunName, directory);
        store.RecordAudit("deployment", "network.release.requested", "managed-ipv4");
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
            deadline.CancelAfter(TimeSpan.FromMinutes(1));
            await network.ReleaseAsync(deadline.Token);
        }
        catch
        {
            store.RecordAudit("deployment", "network.release.failed", "managed-ipv4");
            throw;
        }
        store.RecordAudit("deployment", "network.released", "managed-ipv4");
        Console.WriteLine("Managed IPv4 network released.");
        return 0;
    }
    if (args.Length != 0)
    {
        Console.Error.WriteLine("Usage: Tongyan.Vpn.Daemon [--check-tun | --release-managed-network]");
        return 2;
    }
    await DaemonHost.RunAsync(directory, tunName, shutdown.Token);
    return 0;
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    return args is ["--release-managed-network"] ? 130 : 0;
}
catch (ManagedNetworkException ex)
{
    Console.Error.WriteLine($"Managed IPv4 network operation failed ({ex.Code}).");
    return 1;
}
catch (Exception ex) when (ex is InvalidSendQueueConfigurationException or InvalidTunReadConfigurationException
    or InvalidTlsBatchConfigurationException or InvalidSingleQueueWaitConfigurationException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
catch (Exception ex)
{
    // 系统异常仅打印类型；不可将第三方库中包含路径、凭据的消息写到输出。
    Console.Error.WriteLine($"VPN daemon stopped ({ex.GetType().Name}).");
    return 1;
}
