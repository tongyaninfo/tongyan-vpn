using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class VpnListenerTests
{
    [Fact]
    public async Task LoopbackSwitchServesTlsImmediatelyAndLeavesThePreviousTlsSessionUsable()
    {
        // 端口由内核分配，所有 TCP 请求和监听均严格限制在 IPv4 回环。
        static Socket OpenLoopback(int port) => VpnListener.OpenTcp(new IPEndPoint(IPAddress.Loopback, port));
        static int PortOf(Socket socket) => ((IPEndPoint)socket.LocalEndPoint!).Port;
        using var first = OpenLoopback(0);
        using var reserved = OpenLoopback(0);
        using var busy = OpenLoopback(0);
        int oldPort = PortOf(first), targetPort = PortOf(reserved), busyPort = PortOf(busy);
        ServerSettings settings = new("test", oldPort, "localhost", "", 1);
        using var listener = new VpnListener(oldPort, () => settings, p => p == oldPort ? first : OpenLoopback(p));
        using var certificate = VpnStore.CreateSelfSigned("localhost");
        string pinned = certificate.GetCertHashString(HashAlgorithmName.SHA256);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;

        async Task<(SslStream Client, SslStream Server)> Handshake(int port)
        {
            var accepted = listener.AcceptAsync(token);
            var outgoing = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await outgoing.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), token);
            var server = new SslStream(new NetworkStream(await accepted, ownsSocket: true));
            var client = new SslStream(new NetworkStream(outgoing, ownsSocket: true), false,
                (_, peer, _, errors) => peer?.GetCertHashString(HashAlgorithmName.SHA256) == pinned &&
                    (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None);
            try
            {
                await Task.WhenAll(
                    server.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, token),
                    client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost" }, token));
                return (client, server);
            }
            catch { client.Dispose(); server.Dispose(); throw; }
        }
        var original = await Handshake(oldPort);
        using var originalClient = original.Client;
        using var originalServer = original.Server;
        settings = settings with { VpnPort = targetPort, Revision = 2 };
        reserved.Dispose();
        Assert.Equal(("OK", (int?)targetPort), listener.Apply(2, token));
        using var refused = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var error = await Assert.ThrowsAsync<SocketException>(async () =>
            await refused.ConnectAsync(new IPEndPoint(IPAddress.Loopback, oldPort), token));
        Assert.Equal(SocketError.ConnectionRefused, error.SocketErrorCode);

        var replacement = await Handshake(targetPort);
        using var newClient = replacement.Client;
        using var newServer = replacement.Server;
        settings = settings with { VpnPort = busyPort, Revision = 3 };
        Assert.Equal(("LISTENER_PORT_IN_USE", (int?)targetPort), listener.Apply(3, token));
        var surviving = await Handshake(targetPort);
        using var survivingClient = surviving.Client;
        using var survivingServer = surviving.Server;
        byte[] payload = "accepted before switch"u8.ToArray(), received = new byte[payload.Length];
        await originalClient.WriteAsync(payload, token);
        await originalServer.ReadExactlyAsync(received, token);
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task ApplyRetiresOnlyTheOldListenerAndPreservesAcceptedConnections()
    {
        // 用专属 Unix 套接字路径表示各逻辑端口，覆盖真实 accept/close，无需 TCP 监听或 TUN。
        string directory = Directory.CreateTempSubdirectory("vpn-l-").FullName;
        UnixDomainSocketEndPoint Address(int port) => new(Path.Combine(directory, port.ToString()));
        Socket NewSocket() => new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        int opens = 0;
        Socket Open(int port)
        {
            var socket = NewSocket();
            try
            {
                socket.Bind(Address(port));
                socket.Listen(8);
                Interlocked.Increment(ref opens);
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        const int oldPort = 2443, newPort = 3443, busyPort = 4443;
        ServerSettings settings = new("vpn", oldPort, "localhost", "", 1);
        using var listener = new VpnListener(oldPort, () => settings, Open);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var ipc = new IpcEndpoint(registry, listener);
        Task<TunnelIpcResponse> Apply(int revision, string? actor = "admin") =>
            ipc.ExecuteAsync(new("apply", "listener.apply", actor, Revision: revision), token);
        Task<TunnelIpcResponse> Status() => ipc.ExecuteAsync(new("read", "listener.status"), token);

        using var connected = NewSocket();
        await connected.ConnectAsync(Address(oldPort), token);
        using var established = await listener.AcceptAsync(token);
        var pendingAccept = listener.AcceptAsync(token).AsTask();
        Assert.Equal(oldPort, (await Status()).ListeningPort);
        settings = settings with { Revision = 2, VpnPort = newPort };
        Assert.Equal("INVALID_REQUEST", (await Apply(2, null)).Code);
        Assert.Equal("STATE_CONFLICT", (await Apply(1)).Code);
        Assert.Equal(oldPort, (await Status()).ListeningPort);

        var replies = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => Apply(2))));
        Assert.All(replies, reply => { Assert.True(reply.Success); Assert.Equal(newPort, reply.ListeningPort); });
        Assert.Equal(2, opens);
        // 旧端口此时已拒绝新的连接；切换前等待旧监听的 accept 转为从新端口接收。
        using var late = NewSocket();
        await Assert.ThrowsAsync<SocketException>(async () => await late.ConnectAsync(Address(oldPort), token));
        using var next = NewSocket();
        await next.ConnectAsync(Address(newPort), token);
        using var accepted = await pendingAccept.WaitAsync(token);
        byte[] buffer = new byte[1];
        await next.SendAsync(new byte[] { 1 }, SocketFlags.None, token);
        Assert.Equal(1, await accepted.ReceiveAsync(buffer, SocketFlags.None, token));
        Assert.Equal(1, buffer[0]);
        await connected.SendAsync(new byte[] { 2 }, SocketFlags.None, token);
        Assert.Equal(1, await established.ReceiveAsync(buffer, SocketFlags.None, token));
        Assert.Equal(2, buffer[0]);

        using var occupied = Open(busyPort);
        settings = settings with { Revision = 3, VpnPort = busyPort };
        var failed = await Apply(3);
        Assert.False(failed.Success);
        Assert.Equal("LISTENER_PORT_IN_USE", failed.Code);
        Assert.Equal(newPort, failed.ListeningPort);
        using var afterFailure = NewSocket();
        await afterFailure.ConnectAsync(Address(newPort), token);
        using var stillServing = await listener.AcceptAsync(token);
        Assert.Equal(newPort, (await Status()).ListeningPort);

        occupied.Dispose();
        var retry = await Apply(3);
        Assert.True(retry.Success);
        Assert.Equal(busyPort, retry.ListeningPort);
        Assert.Equal("STATE_CONFLICT", (await Apply(2)).Code);
        listener.Dispose();
        Assert.Equal("LISTENER_UNAVAILABLE", (await Status()).Code);
        Assert.Equal("LISTENER_UNAVAILABLE", (await Apply(3)).Code);
    }
}
