using System.Net.Sockets;
using System.Text.Json;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Daemon.Workers;

internal static class DaemonHost
{
    internal static async Task RunAsync(string directory, string tunName, CancellationToken host)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("Only Linux data planes are supported.");
        int sendQueueFrames = SendQueueOptions.Parse(Environment.GetEnvironmentVariable(SendQueueOptions.EnvironmentVariable));
        int singleQueueWaitUs = SendQueueOptions.ParseSingleQueueWait(Environment.GetEnvironmentVariable(SendQueueOptions.SingleQueueWaitVariable));
        int tunReadBatch = TunReadOptions.Parse(Environment.GetEnvironmentVariable(TunReadOptions.EnvironmentVariable));
        bool batchTlsRecords = SendQueueOptions.ParseTlsBatch(Environment.GetEnvironmentVariable(SendQueueOptions.TlsBatchVariable));
        var store = new VpnStore(directory, workerId: 2);
        await using var buffer = new BufferedSyslogActivities(activity => store.QueueSyslog(activity), store.RecordSyslogDrops,
            writeBatch: batch =>
        {
            try { WriteLocalDiagnostics(batch, Console.Error); }
            catch (IOException) { /* 本机标准错误流不可写时，远端队列仍继续落盘。 */ }
            store.QueueSyslogBatch(batch.Where(ShouldForward).ToArray());
        });
        store.AttachSyslogPublisher(buffer);
        var activities = new DaemonActivities(buffer.Publish, TimeProvider.System);
        try { await RunDataPlaneAsync(store, tunName, activities, sendQueueFrames, tunReadBatch, batchTlsRecords, singleQueueWaitUs, host); }
        catch (OperationCanceledException) when (host.IsCancellationRequested) { }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            activities.Event("vpn-daemon", "daemon.failed", 2);
            throw;
        }
        finally { activities.Flush(force: true); }
        activities.Event("vpn-daemon", "daemon.stopped", 5);
    }

    // 热切失败有管理审计，逐会话丢包已有分类汇总，避免将本地补充诊断再次外发。
    internal static bool ShouldForward(SyslogActivity activity) =>
        (activity.AppName, activity.EventCode) is not (("vpn-daemon", "listener.rebind.failed") or ("vpn-tun", "tun.session.drops"));

    internal static void WriteLocalDiagnostics(IReadOnlyList<SyslogActivity> batch, TextWriter output)
    {
        foreach (var activity in batch)
        {
            var fields = activity.Fields;
            if (activity.EventCode == "storage.auth.failed")
                output.WriteLine("VPN authorization unavailable. Closing affected sessions.");
            else if (activity.EventCode == "storage.auth.recovered")
                output.WriteLine("VPN authorization storage recovered.");
            else if (activity.EventCode is "listener.bind.failed" or "listener.rebind.failed" &&
                fields != null && fields.TryGetValue("port", out var port) && fields.TryGetValue("reasonCode", out var code))
                output.WriteLine($"VPN TCP port {port}: {code}.");
            else if (activity.EventCode == "tun.session.drops" && fields != null &&
                fields.TryGetValue("sessionId", out var id) && fields.TryGetValue("count", out var total))
                output.WriteLine($"Tunnel {id}: dropped {total} packets.");
            else if (fields != null && fields.TryGetValue("count", out var count) &&
                fields.TryGetValue("reasonCode", out var reason))
                output.WriteLine($"{activity.AppName} {activity.EventCode}: {reason} count={count}.");
        }
    }

    private static async Task RunDataPlaneAsync(VpnStore store, string tunName, DaemonActivities activities,
        int sendQueueFrames, int tunReadBatch, bool batchTlsRecords, int singleQueueWaitUs, CancellationToken host)
    {
        using var owner = new FileStream(Path.Combine(store.DataDirectory, "daemon.lock"),
            FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        store.Migrate();
        var settings = store.GetSettings();
        if (settings == null) Console.WriteLine("Waiting for initial configuration.");
        while (settings == null)
        {
            await Task.Delay(TimeSpan.FromSeconds(2), host);
            settings = store.GetSettings();
        }

        await using var security = new SecurityAdmission(TimeProvider.System, store.ReadSecurityState,
            store.ReadSecurityVersion, store.WriteSecurityEvents, store.NewSecurityEventId,
            reason => activities.Repeated("vpn-storage", "security.sampling", 4, reason));
        var certificate = new VpnTlsIdentity(store, activities);
        using var tun = OpenTunnel(tunName, activities);
        using var ipcSocket = IpcEndpoint.Open(store.DataDirectory);
        using var vpnListener = new VpnListener(settings.VpnPort, store.GetSettings, activities: activities);
        store.RecoverTunnels();

        using var life = CancellationTokenSource.CreateLinkedTokenSource(host);
        bool storageFailed = false;
        var ids = new YiteIdService(2);
        void ReportTraffic(string reason) =>
            activities.Repeated("vpn-storage", "traffic.sampling", reason == "write-recovered" ? 5 : 4, reason);
        await using var bucketWriter = new TrafficBucketWriter(store.WriteTrafficBucket, ReportTraffic);
        var traffic = new TrafficMeter(TimeProvider.System, bucketWriter.Enqueue, ReportTraffic);
        var resourceAudit = new SessionResourceAudit(TimeProvider.System, store.WriteSessionAuditBatch,
            activities.SessionAudit);
        var active = new TunnelRegistry(ids.NewId, (session, policyRevision, userRevision) =>
            store.StartTunnel(session, policyRevision, userRevision, collectResources: true), store.EndTunnel, () =>
        {
            Volatile.Write(ref storageFailed, true);
            life.Cancel();
        }, resourceAudit, activities, traffic, sendQueueFrames: sendQueueFrames, waitOnSingleTunQueue: singleQueueWaitUs != 0);
        using var stopTunWait = life.Token.Register(active.CancelPendingTunWait);
        var queueWaitTrial = Environment.GetEnvironmentVariable(SingleQueueWaitTrial.EnvironmentVariable) == "1"
            ? new SingleQueueWaitTrial(active.SetSingleTunQueueWait) : null;
        int liveQueueFrames = sendQueueFrames;
        var writerTrial = queueWaitTrial != null && batchTlsRecords && sendQueueFrames == SendQueueOptions.TrialBaselineFrames
            ? new TlsWriterTrial() : null;
        bool readTrialPresent = false;
        RefreshQueueTrials();
        // 延迟构造特权执行器，外部管理模式不读取或写入宿主路由、防火墙。
        Lazy<LinuxManagedNetwork> NetworkExecutor(string name) => new(() => new(name, store.DataDirectory));
        var executor = NetworkExecutor(tunName);
        var network = new ManagedNetworkController(Environment.GetEnvironmentVariable("TONGYAN_VPN_NETWORK_MODE"),
            tunName, () => ManagedNetworkPlan.Create(store.ReadManagedNetworkGroups(), active.ManagedNetworkOverrides),
            (plan, beforeChange, token) => executor.Value.ApplyAsync(plan, beforeChange, token),
            token => executor.Value.ReleaseAsync(token),
            (action, detail) => RecordNetworkAudit(store, action, detail));
        var tunNames = new TunNameCoordinator(tun.InterfaceIndex, tun.AttachedName, TunNameSettings.CanRename,
            LinuxTunDevice.LookupIndex, RenameTunnelAsync);
        var ipc = new IpcEndpoint(active, vpnListener, traffic, bucketWriter.Status, resourceAudit, activities,
            network.ReadStatus, tunNames, security);
        var vpn = new VpnEndpoint(settings, store.GetVpnGroups, store.AuthenticateVpn, store.ValidateVpnAccess, tun, active,
            activities, readPageTitle: () => store.GetSettings()?.Title, readClientDownloads: store.GetClientDownloads,
            openClientDownload: store.OpenClientDownload, prepareNetwork: network.PrepareConnectionAsync,
            batchTlsRecords: batchTlsRecords, writerTrial: writerTrial, security: security);
        Console.WriteLine($"VPN TCP {settings.VpnPort}, interface {tunName}, TUN read batch {tunReadBatch}, TLS batch {(batchTlsRecords ? 8 : 1)}, single queue wait {singleQueueWaitUs} us, ready.");
        activities.Event("vpn-daemon", "daemon.ready", 5, ("port", settings.VpnPort.ToString()));
        Task[] services =
        [
            network.RunAsync(life.Token),
            AcceptAsync(vpnListener.AcceptAsync, "vpn-daemon", 128, (socket, token, established) => vpn.ServeAsync(socket, certificate.ForHandshake, token, established), activities, life, waitForHandshake: true),
            AcceptAsync(ipcSocket.AcceptAsync, "vpn-ipc", 8, (socket, token, _) => ipc.HandleAsync(socket, token), activities, life),
            traffic.SampleAsync(life.Token),
            resourceAudit.RunAsync(life.Token),
            security.ObserveStateAsync(life.Token),
            RefreshAuthorizationAsync(),
            StartTunnelReader(tunReadBatch, tun.ReadPacket, active.RouteToClient,
                () => activities.Event("vpn-tun", "tun.read.failed", 2), life.Token)
        ];
        try { await await Task.WhenAny(services); }
        finally
        {
            await life.CancelAsync();
            try { await Task.WhenAll(services); }
            catch (OperationCanceledException) when (life.IsCancellationRequested) { }
            finally
            {
                traffic.Finish();
                // 各连接和对账器已排空，再收回本实例的网络配置。停机清理独立限时，不使用已取消的 host。
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                try { await network.ReleaseAsync(cleanup.Token); }
                catch (Exception ex) when (ex is not OutOfMemoryException && !cleanup.IsCancellationRequested)
                {
                    await network.ReleaseAsync(cleanup.Token);
                }
            }
        }
        if (Volatile.Read(ref storageFailed)) throw new IOException("Session persistence failed.");

        async Task<string> RenameTunnelAsync(string from, string to, CancellationToken token)
        {
            tun.SetRenaming(true);
            try
            {
                return await network.RenameTunAsync(from, to, tun.AttachedName,
                    (old, next, command) => TunNameCoordinator.RenameLinuxAsync(tun, old, next, command),
                    name => executor = NetworkExecutor(name), token);
            }
            finally { tun.SetRenaming(false); }
        }

        void RefreshQueueTrials()
        {
            if (queueWaitTrial == null) return;
            queueWaitTrial.Refresh();
            int writerMode = writerTrial == null ? 0 : TlsWriterTrial.ReadMode();
            writerTrial?.Refresh(writerMode, TlsWriterTrial.ReadBatchFrames(), TlsWriterTrial.ReadBatchReuse());
            // 仅对显式允许现场试验、且从 128 帧基线启动的测试机生效。收包路径不读文件。
            if (sendQueueFrames != SendQueueOptions.TrialBaselineFrames) return;
            int frames = SendQueueOptions.ReadTrialFrames();
            if (frames != liveQueueFrames)
            {
                active.SetSendQueueCapacity(frames);
                liveQueueFrames = frames;
                Console.WriteLine($"Send queue trial: {frames} DATA frames requested.");
            }
            if (!batchTlsRecords) return;
            bool? requested = ControlledTrialFile.Read<bool?>(ControlledTrialFile.DirectoryPath + "/tun-read-backpressure",
                ControlledTrialFile.ReadSwitch, null);
            if (!requested.HasValue && !readTrialPresent) return;
            // 两种诊断不同时施加。唯一上线、128 帧和旧短等待互斥由注册表在同一把锁下核对。
            active.SetTunReadBackpressure(requested == true && writerMode == 0);
            readTrialPresent = requested.HasValue;
            if (readTrialPresent)
            {
                var sample = new { atUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), mode = requested == true ? 1 : 0,
                    state = active.TunReadBackpressureSnapshot() };
                Console.WriteLine("TUN read pressure sample " + JsonSerializer.Serialize(sample));
            }
            else Console.WriteLine("TUN read pressure trial inactive.");
        }

        async Task RefreshAuthorizationAsync()
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
            while (await timer.WaitForNextTickAsync(life.Token))
            {
                RefreshQueueTrials();
                active.CheckAuthorization(store.GetActivePeerAccess);
                activities.Flush();
            }
        }
    }

    internal static Task StartTunnelReader(int batchSize, Func<byte[], bool, int> read, Action<ReadOnlySpan<byte>> route,
        Action readFailed, CancellationToken token)
    {
        // 同步 poll 可能贯穿服务整个生命周期，独占后台线程以免占用处理 TLS 延续的线程池工作线程。
        return Task.Factory.StartNew(() =>
        {
            Thread.CurrentThread.Name = "vpn-tun-reader";
            RunTunnelReader(batchSize, read, route, readFailed, token);
        }, token, TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);
    }

    internal static void RunTunnelReader(int batchSize, Func<byte[], bool, int> read, Action<ReadOnlySpan<byte>> route,
        Action readFailed, CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(batchSize, 1);
        // 单一读者复用大缓冲以便路由层拒绝超 MTU 的包。读完即同步路由，每包之间都能响应取消。
        byte[] packet = new byte[65536];
        int waitOnlyRounds = 0;
        while (!token.IsCancellationRequested)
        {
            int limit = batchSize;
            if (waitOnlyRounds > 0)
            {
                waitOnlyRounds--;
                limit = 1;
            }
            bool observeBatch = TlsWriterProbe.EnabledOnAnySession;
            try
            {
                for (int index = 0; index < limit && !token.IsCancellationRequested; index++)
                {
                    int size;
                    try { size = read(packet, index == 0); }
                    catch (IOException)
                    {
                        readFailed();
                        throw;
                    }
                    // poll 超时、read 遇到 EAGAIN 或 EINTR 后，下次从阻塞等待开始，空闲时不会自旋。
                    if (size == 0)
                    {
                        // 单包后立刻读空表明供包稀疏，接下来七次等待按单包读取，再探测是否恢复积压。
                        if (index == 1) waitOnlyRounds = 7;
                        break;
                    }
                    if (observeBatch) TlsWriterProbe.SetTunPacketIndex(index + 1);
                    route(packet.AsSpan(0, size));
                }
            }
            finally
            {
                if (observeBatch) TlsWriterProbe.CompleteTunBatch();
            }
        }
    }

    private static void RecordNetworkAudit(VpnStore store, NetworkAuditEvent phase, string detail)
    {
        // 封闭枚举同时限定可靠审计和 Syslog 事件，不接收 IPC 或组配置传来的事件名称。
        switch (phase)
        {
            case NetworkAuditEvent.ApplyRequested: store.RecordAudit("daemon", "network.apply.requested", detail); break;
            case NetworkAuditEvent.Applied: store.RecordAudit("daemon", "network.applied", detail); break;
            case NetworkAuditEvent.ApplyFailed: store.RecordAudit("daemon", "network.apply.failed", detail); break;
            case NetworkAuditEvent.ReleaseRequested: store.RecordAudit("daemon", "network.release.requested", detail); break;
            case NetworkAuditEvent.Released: store.RecordAudit("daemon", "network.released", detail); break;
            case NetworkAuditEvent.ReleaseFailed: store.RecordAudit("daemon", "network.release.failed", detail); break;
            default: throw new ArgumentOutOfRangeException(nameof(phase));
        }
    }

    private static LinuxTunDevice OpenTunnel(string tunName, DaemonActivities activities)
    {
        try { return LinuxTunDevice.Open(tunName); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Console.Error.WriteLine("Configured TUN attach failed. Check the interface, device ownership and permissions.");
            activities.Event("vpn-tun", "tun.attach.failed", 2);
            throw;
        }
    }

    private static async Task AcceptAsync(Func<CancellationToken, ValueTask<Socket>> accept, string module, int limit, Func<Socket, CancellationToken, Action, Task> serve,
        DaemonActivities activities, CancellationTokenSource life, bool waitForHandshake = false)
    {
        var token = life.Token;
        var workers = new ConnectionWorkers(limit);
        try
        {
            while (!token.IsCancellationRequested)
            {
                if (waitForHandshake)
                {
                    await workers.AcceptAndStartAsync(accept, HandleAsync, token);
                    continue;
                }
                Socket client = await accept(token);
                if (!workers.TryStart(established => HandleAsync(client, established)))
                {
                    client.Dispose();
                    activities.Repeated(module, "connection.rejected", 4, "capacity");
                }
            }
        }
        catch
        {
            // 监听器故障时先取消现有连接，避免等待长会话阻塞整个进程退出。
            await life.CancelAsync();
            throw;
        }
        finally { await workers.DrainAsync(); }

        async Task HandleAsync(Socket client, Action established)
        {
            using (client)
            {
                try { await serve(client, token, established); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // 不输出请求、凭据或源地址；连接局部故障不会终止其他会话。
                    if (!token.IsCancellationRequested && module == "vpn-ipc")
                    {
                        var cause = ex switch
                        {
                            System.Text.Json.JsonException => "invalid-json",
                            InvalidDataException => "invalid-frame",
                            OperationCanceledException => "request-timeout",
                            IOException or SocketException => "connection-interrupted",
                            _ => "internal-error"
                        };
                        activities.Repeated(module, "ipc.request.failed", cause == "internal-error" ? 3 : 4, cause);
                    }
                    else if (!token.IsCancellationRequested && ex is not (IOException or InvalidDataException or OperationCanceledException or System.Security.Authentication.AuthenticationException))
                        activities.Repeated(module, "connection.failed", 3, "internal-error");
                }
            }
        }
    }
}
