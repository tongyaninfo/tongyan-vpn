using System.Net.Sockets;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 限制尚未交给在线隧道的处理器。连接即使已归还接入名额，停机也会等待其审计和租约释放。
internal sealed class ConnectionWorkers(int capacity)
{
    private readonly SemaphoreSlim admission = new(capacity, capacity);
    private readonly HashSet<Task> running = [];

    internal bool TryStart(Func<Action, Task> handle)
    {
        if (!admission.Wait(0)) return false;
        Start(handle);
        return true;
    }

    // VPN 先等待握手处理器再接受套接字。突发连接在监听队列等待，不累积等待握手的托管任务。
    internal async Task AcceptAndStartAsync(Func<CancellationToken, ValueTask<Socket>> accept,
        Func<Socket, Action, Task> handle, CancellationToken token)
    {
        await admission.WaitAsync(token);
        Socket client;
        try { client = await accept(token); }
        catch { admission.Release(); throw; }
        Start(established => handle(client, established));
    }

    private void Start(Func<Action, Task> handle)
    {
        int released = 0;
        void ReleaseAdmission()
        {
            if (Interlocked.Exchange(ref released, 1) == 0) admission.Release();
        }
        async Task RunAsync()
        {
            try { await handle(ReleaseAdmission); }
            finally { ReleaseAdmission(); }
        }

        var task = RunAsync();
        lock (running) running.Add(task);
        _ = task.ContinueWith(done =>
        {
            lock (running) running.Remove(done);
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    // 接受循环已经退出，此后不会再添加任务。
    internal Task DrainAsync() { lock (running) return Task.WhenAll(running); }
}
