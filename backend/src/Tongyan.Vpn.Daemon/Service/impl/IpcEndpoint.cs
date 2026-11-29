using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class IpcEndpoint(TunnelRegistry registry, VpnListener? listener = null, TrafficMeter? traffic = null,
    Func<TrafficPersistenceStatus>? persistenceStatus = null, SessionResourceAudit? resourceAudit = null,
    DaemonActivities? activities = null, Func<ManagedNetworkStatus>? networkStatus = null,
    TunNameCoordinator? tunNames = null, SecurityAdmission? security = null)
{
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    internal static Socket Open(string directory)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        if ((File.GetUnixFileMode(directory) & UnixFileMode.OtherWrite) != 0)
            throw new IOException("Unsafe data directory permissions.");
        string path = Path.Combine(directory, "daemon.sock");
        // 调用方持有 daemon.lock；崩溃遗留的 Unix socket 必须属于当前帐号。拒绝链接和普通文件。
        const int atFdcwd = -100, noFollow = 0x100;
        const uint typeAndUid = 0x9;
        byte[] attributes = new byte[256];
        if (statx(atFdcwd, path, noFollow, typeAndUid, attributes) == 0)
        {
            ushort mode = BitConverter.ToUInt16(attributes, 28);
            uint owner = BitConverter.ToUInt32(attributes, 20);
            if ((mode & 0xf000) != 0xc000 || owner != geteuid()) throw new IOException("Unexpected IPC path owner or type.");
            File.Delete(path);
        }
        else if (Marshal.GetLastPInvokeError() != 2) throw new IOException("Cannot inspect IPC path.");

        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            socket.Bind(new UnixDomainSocketEndPoint(path));
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
            socket.Listen(16);
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int statx(int dirfd, string path, int flags, uint mask, [Out] byte[] attributes);
    [DllImport("libc")] private static extern uint geteuid();

    internal async Task HandleAsync(Socket socket, CancellationToken host)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(host);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        using var stream = new NetworkStream(socket, ownsSocket: true);
        using var reader = new BufferedStream(stream);
        var raw = await BoundedInput.ReadLineAsync(reader, 4096, deadline.Token);
        var request = JsonSerializer.Deserialize<TunnelIpcRequest>(raw, Json);
        if (request?.Command == "tun.name.apply") deadline.CancelAfter(TimeSpan.FromSeconds(60));
        var response = await ExecuteAsync(request, deadline.Token);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(response, Json);
        if (bytes.Length >= 1 << 20) throw new InvalidDataException("IPC response too large.");
        await stream.WriteAsync(bytes, deadline.Token);
        await stream.WriteAsync("\n"u8.ToArray(), deadline.Token);
    }

    internal async Task<TunnelIpcResponse> ExecuteAsync(TunnelIpcRequest? request, CancellationToken token)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.RequestId) || request.RequestId.Length > 128)
            return InvalidRequest("", "invalid-request-id");
        string id = request.RequestId;
        if (request.Command == "sessions.recent-send-diagnostics")
            return new(id, true, "OK", RecentSendDiagnostics: registry.RecentDiagnostics.Read());
        if (request.Command == "sessions.map")
        {
            int size = request.PageSize ?? 100;
            if (size is < 1 or > 100 || request.SessionId is { Length: 0 or > 32 })
                return InvalidRequest(id, "invalid-map-page");
            return registry.ReadMapPage(request.SessionId, size) is { } map
                ? new(id, true, "OK", MapPage: map)
                : new(id, false, "SESSION_MAP_CHANGED");
        }
        if (request.Command == "network.status")
            return networkStatus == null ? new(id, false, "NETWORK_UNAVAILABLE") :
                new(id, true, "OK", ManagedNetwork: networkStatus());
        if (request.Command == "tun.name.status")
            return tunNames?.ReadStatus() is { } name ? new(id, true, "OK", TunName: name) :
                new(id, false, "TUN_RENAME_UNAVAILABLE");
        if (request.Command == "tun.name.apply")
        {
            if (request.TunName is not { } change || string.IsNullOrWhiteSpace(request.Actor) || request.Actor.Length > 128)
                return InvalidRequest(id, "invalid-tun-name");
            if (tunNames == null) return new(id, false, "TUN_RENAME_UNAVAILABLE");
            var (code, status) = await tunNames.ApplyAsync(change, token);
            return new(id, code == "OK", code, TunName: status);
        }
        if (request.Command == "sessions")
        {
            bool legacy = request.Page == null && request.PageSize == null;
            int page = request.Page ?? 1, size = request.PageSize ?? 50;
            if (page is < 1 or > 1000000 || size is < 1 or > 100) return InvalidRequest(id, "invalid-page");
            var (items, total) = registry.ActivePage(page, legacy ? 128 : size);
            if (legacy && total > 128) return new(id, false, "PAGINATION_REQUIRED");
            return new(id, true, "OK", items, SessionsTotal: total);
        }
        if (request.Command == "audit.resources.status")
            return resourceAudit == null ? new(id, false, "AUDIT_UNAVAILABLE") : new(id, true, "OK", ResourceAudit: resourceAudit.Status());
        if (request.Command == "security.status")
            return security != null && listener?.ListeningPort.HasValue == true
                ? new(id, true, "OK", Security: security.Status()) : new(id, false, "SECURITY_UNAVAILABLE");
        if (request.Command == "traffic")
        {
            var users = request.UserIds;
            if (users is { Length: > 100 } || users != null && (users.Any(user =>
                    string.IsNullOrEmpty(user) || user[0] == '0' ||
                    !long.TryParse(user, NumberStyles.None, CultureInfo.InvariantCulture, out long numericId) || numericId <= 0)
                || users.Distinct(StringComparer.Ordinal).Count() != users.Length))
                return InvalidRequest(id, "invalid-user-filter");
            if (traffic == null) return new(id, false, "TRAFFIC_UNAVAILABLE");
            return new(id, true, "OK", Traffic: traffic.Read(users, request.After) with { Persistence = persistenceStatus?.Invoke() });
        }
        if (request.Command == "listener.status")
        {
            var port = listener?.ListeningPort;
            return new(id, port.HasValue, port.HasValue ? "OK" : "LISTENER_UNAVAILABLE", ListeningPort: port);
        }
        if (request.Command == "listener.apply")
        {
            if (request.Revision is not > 0 || string.IsNullOrWhiteSpace(request.Actor) || request.Actor.Length > 128)
                return InvalidRequest(id, "invalid-listener-apply");
            if (listener == null) return new(id, false, "LISTENER_UNAVAILABLE");
            var (code, port) = listener.Apply(request.Revision.Value, token);
            return new(id, code == "OK", code, ListeningPort: port);
        }
        if (request.Command != "disconnect") return InvalidRequest(id, "unknown-command");
        if (string.IsNullOrWhiteSpace(request.Actor) || request.Actor.Length > 128 ||
            string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Length > 256 ||
            string.IsNullOrEmpty(request.SessionId) || request.SessionId.Length > 32)
            return InvalidRequest(id, "invalid-disconnect");
        Task<bool>? ended = registry.Disconnect(request.SessionId, request.Reason.Trim());
        if (ended == null) return new(id, false, "NOT_FOUND");
        bool released = await ended.WaitAsync(token);
        return new(id, released, released ? "OK" : "STORAGE_UNAVAILABLE");
    }

    private TunnelIpcResponse InvalidRequest(string id, string reason)
    {
        // 命令名、操作者和原因均可能来自输入；只把固定分类写入日志。
        activities?.Repeated("vpn-ipc", "ipc.request.failed", 4, reason);
        return new(id, false, "INVALID_REQUEST");
    }
}
