using System.Globalization;
using System.Net.Sockets;
using System.Text;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class TunNameCoordinator(uint index, Func<string?> readName, Func<string, bool> isEditable,
    Func<string, uint> lookupIndex, Func<string, string, CancellationToken, Task<string>> changeName)
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private string revision = Guid.NewGuid().ToString("N");

    internal TunNameStatus? ReadStatus() => readName() is { } name
        ? new(name, index, gate.CurrentCount != 0 && isEditable(name), Volatile.Read(ref revision)) : null;

    internal async Task<(string Code, TunNameStatus? Status)> ApplyAsync(TunNameRequest request, CancellationToken token)
    {
        if (!request.Confirmed || !TunNameValidation.IsNewName(request.Name) ||
            !TunNameValidation.IsExistingName(request.ExpectedName) || request.InterfaceIndex == 0 ||
            !TunNameValidation.IsRevision(request.Revision))
            return ("INVALID_REQUEST", null);
        if (!await gate.WaitAsync(0, token)) return ("TUN_BUSY", null);
        try
        {
            string? old = readName();
            if (old == null) return ("TUN_RENAME_UNAVAILABLE", null);
            if (request.ExpectedName != old || request.InterfaceIndex != index || request.Revision != revision)
                return ("TUN_STATE_CONFLICT", null);
            if (!isEditable(old)) return ("TUN_NAME_LOCKED", null);
            if (request.Name == old) return ("OK", new(old, index, true, revision));
            if (lookupIndex(request.Name) != 0) return ("TUN_NAME_IN_USE", null);

            string result = await changeName(old, request.Name, token);
            string? actual = readName();
            // 即使回滚未确认，也让修改前读到的修订号立即失效。
            if (actual != old || result == "TUN_ROLLBACK_FAILED")
                Volatile.Write(ref revision, Guid.NewGuid().ToString("N"));
            if (result != "OK") return (result, null);
            if (actual != request.Name) return ("TUN_ROLLBACK_FAILED", null);
            return ("OK", new(actual, index, isEditable(actual), revision));
        }
        finally { gate.Release(); }
    }

    internal static async Task<string> RenameLinuxAsync(LinuxTunDevice device, string from, string to, CancellationToken token)
    {
        string code;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(12));
        try
        {
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(TunNameSettings.RenameSocket), deadline.Token);
            using var stream = new NetworkStream(socket);
            using var reader = new BufferedStream(stream);
            string request = string.Create(CultureInfo.InvariantCulture, $"rename {from} {to} {device.InterfaceIndex}\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(request), deadline.Token);
            code = Encoding.ASCII.GetString(await BoundedInput.ReadLineAsync(reader, 64, deadline.Token));
        }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException)
        {
            code = "TUN_RENAME_UNAVAILABLE";
        }

        // 回执可能在更名完成后丢失。以原有文件描述符和持久化结果双重核实。
        string? actual = device.AttachedName();
        if (actual == to)
        {
            try { if (TunNameSettings.ReadSavedName() == to) return "OK"; }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
        if (actual != from || code is "OK" or "TUN_ROLLBACK_FAILED") return "TUN_ROLLBACK_FAILED";
        return code switch
        {
            "TUN_NAME_IN_USE" or "TUN_BUSY" or "TUN_ROUTE_UNSAFE" or "TUN_RENAME_UNAVAILABLE" => code,
            "TUN_NOT_OWNED" => "TUN_NAME_LOCKED",
            _ => "TUN_RENAME_FAILED"
        };
    }
}
