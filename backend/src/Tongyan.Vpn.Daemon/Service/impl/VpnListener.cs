using System.Net;
using System.Net.Sockets;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 只拥有监听套接字。已交给 TLS/会话处理器的连接有独立的生命周期。
internal sealed class VpnListener : IDisposable
{
    private readonly object gate = new();
    private readonly Func<ServerSettings?> readSettings;
    private readonly Func<int, Socket> open;
    private readonly DaemonActivities? activities;
    private Socket? listener;
    private int port;

    internal VpnListener(int initialPort, Func<ServerSettings?> readSettings, Func<int, Socket>? open = null, DaemonActivities? activities = null)
    {
        this.readSettings = readSettings;
        this.open = open ?? (p => OpenTcp(new IPEndPoint(IPAddress.Any, p)));
        this.activities = activities;
        try { listener = this.open(initialPort); }
        catch (SocketException ex)
        {
            activities?.Event("vpn-daemon", "listener.bind.failed", 2, ("reasonCode", ex.SocketErrorCode.ToString()), ("port", initialPort.ToString()));
            throw;
        }
        port = initialPort;
    }

    internal static Socket OpenTcp(IPEndPoint endpoint)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            socket.Bind(endpoint);
            socket.Listen(128);
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    internal int? ListeningPort
    {
        get { lock (gate) return listener is null ? null : port; }
    }

    internal (string Code, int? Port) Apply(int revision, CancellationToken token)
    {
        lock (gate)
        {
            token.ThrowIfCancellationRequested();
            if (listener is null) return ("LISTENER_UNAVAILABLE", null);
            // 端口只从数据库同一次读取的修订取得。串行化比对和切换，过期重试不能改回旧端口。
            ServerSettings? settings;
            try { settings = readSettings(); }
            catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
            { return ("STORAGE_UNAVAILABLE", port); }
            if (settings == null || settings.Revision != revision) return ("STATE_CONFLICT", port);
            if (settings.VpnPort == port) return ("OK", port);
            if (settings.VpnPort is < 1 or > 65535) return ("LISTENER_BIND_FAILED", port);
            token.ThrowIfCancellationRequested();
            Socket next;
            try { next = open(settings.VpnPort); }
            catch (SocketException e)
            {
                // 远端接收管理面的已审计操作结果；底层套接字错误仅交给后台本机诊断。
                activities?.Event("vpn-daemon", "listener.rebind.failed", 4,
                    ("reasonCode", e.SocketErrorCode.ToString()), ("port", settings.VpnPort.ToString()));
                return (e.SocketErrorCode == SocketError.AddressAlreadyInUse ? "LISTENER_PORT_IN_USE" : "LISTENER_BIND_FAILED", port);
            }
            var retired = listener;
            listener = next;
            port = settings.VpnPort;
            retired.Dispose();
            return ("OK", port);
        }
    }

    internal async ValueTask<Socket> AcceptAsync(CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            Socket current;
            lock (gate) current = listener ?? throw new ObjectDisposedException(nameof(VpnListener));
            Socket client;
            try { client = await current.AcceptAsync(token); }
            catch (Exception e) when (e is SocketException or ObjectDisposedException or OperationCanceledException)
            {
                // 替换监听会中断旧 accept，当前监听本身的异常仍由 Daemon 处理。
                lock (gate) { if (current == listener) throw; }
                continue;
            }
            lock (gate) { if (current == listener) return client; }
            // 切换时刚从旧队列中取出、尚未交付的连接不进入认证。
            client.Dispose();
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            var retired = listener;
            listener = null;
            retired?.Dispose();
        }
    }
}
