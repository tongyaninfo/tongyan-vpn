using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task SameAccountCanKeep257CstpTunnelsInOneGroupWhileOtherMembersConnect()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var tun = new MemoryDevice();
        var a = Group with { Name = "first", AddressPool = "10.50.0.0/23" };
        var b = Group with { Id = "11", Name = "second", AddressPool = "10.51.0.0/24" };
        int starts = 0, ends = 0;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref starts), (_, _, _) => { },
            (_, _) => Interlocked.Increment(ref ends), () => { });
        VpnIdentity Identity(string user, string? group) => new(user, user, group == a.Name ? a : b, 1);
        var endpoint = new VpnEndpoint(new("Portal", 443, "test.invalid", "", 1), () => [a.Name, b.Name],
            (user, _, group, _) => Identity(user, group), Identity, tun, registry);
        var workers = new ConnectionWorkers(128);
        var clients = new List<Pipe>();
        var failures = new ConcurrentQueue<Exception>();
        try
        {
            const int sameAccount = 257, otherGroup = 129;
            for (int i = 0; i < sameAccount + otherGroup; i++)
            {
                var group = i < sameAccount ? a : b;
                var username = i < sameAccount ? "1" : (i - sameAccount + 1).ToString();
                var input = new Pipe();
                clients.Add(input);
                string cookie = await LoginTicket(endpoint, username, group.Name, stop.Token);
                await input.Writer.WriteAsync(ConnectRequest(cookie), stop.Token);
                var connected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                Assert.True(workers.TryStart(async established =>
                {
                    try
                    {
                        using var reader = input.Reader.AsStream();
                        using var output = new MemoryStream();
                        await endpoint.ServeAuthenticatedAsync(reader, output, "198.51.100.8", stop.Token,
                            established: () => { established(); connected.SetResult(); });
                        connected.TrySetException(new InvalidOperationException("CONNECT did not establish a tunnel."));
                    }
                    catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
                    catch (Exception ex) { failures.Enqueue(ex); connected.TrySetException(ex); }
                }));
                await connected.Task.WaitAsync(stop.Token);
            }
            // 257 台设备属于同一账号、同一组，另有 129 个成员资格来自另一个组。
            var batches = new List<int>();
            registry.CheckAuthorization(keys =>
            {
                batches.Add(keys.Count);
                return keys.ToDictionary(k => k, _ => new VpnPeerAccess(1, true, true, true));
            });
            Assert.Equal(new[] { 128, 2 }, batches);
            var ipc = new IpcEndpoint(registry);
            var all = new List<TunnelSessionInfo>();
            for (int page = 1; page <= 4; page++)
            {
                var reply = await ipc.ExecuteAsync(new("page", "sessions", Page: page, PageSize: 100), default);
                Assert.True(reply.Success);
                Assert.Equal(sameAccount + otherGroup, reply.SessionsTotal);
                Assert.Equal(page == 4 ? 86 : 100, reply.Sessions!.Length);
                all.AddRange(reply.Sessions);
            }
            Assert.Equal(sameAccount, all.Count(s => s.UserId == "1" && s.GroupId == a.Id));
            Assert.Single(all, s => s.UserId == "1" && s.GroupId == b.Id);
            Assert.Equal(all.Count, all.Select(s => s.Id).Distinct().Count());
            Assert.Equal(all.Count, all.Select(s => s.Address).Distinct().Count());
            Assert.Equal("PAGINATION_REQUIRED", (await ipc.ExecuteAsync(new("3", "sessions"), default)).Code);
            Assert.Equal("INVALID_REQUEST", (await ipc.ExecuteAsync(new("4", "sessions", Page: 1, PageSize: 101), default)).Code);
        }
        finally
        {
            await stop.CancelAsync();
            await workers.DrainAsync().WaitAsync(TimeSpan.FromSeconds(8));
            foreach (var client in clients) await client.Writer.CompleteAsync();
        }
        Assert.Empty(failures);
        Assert.Equal(386, ends);
        Assert.Empty(registry.Active());
    }

    [Fact]
    public async Task PendingConnectQueuesTheNextAcceptAndReturnsHandshakeSlotExactlyOnce()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var tun = new MemoryDevice();
        var group = Group with { AddressPool = "10.50.0.0/30" };
        var user = User with { Group = group };
        int sequence = 0;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref sequence), (_, _, _) => { }, (_, _) => { }, () => { });
        var endpoint = new VpnEndpoint(new("Portal", 443, "test.invalid", "", 1), () => [group.Name],
            (_, _, _, _) => user, (_, _) => user, tun, registry);
        var input = new Pipe();
        string ticket = await LoginTicket(endpoint, user.Username, group.Name, stop.Token);
        await input.Writer.WriteAsync(ConnectRequest(ticket), stop.Token);
        using var inputStream = input.Reader.AsStream();
        using var output = new BlockingConnectOutput();
        var workers = new ConnectionWorkers(1);
        var online = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Assert.True(workers.TryStart(async established =>
        {
            try
            {
                await endpoint.ServeAuthenticatedAsync(inputStream, output, "198.51.100.8", stop.Token,
                    established: () => { established(); online.SetResult(); });
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            finally { ended.SetResult(); }
        }));
        await output.Entered.Task.WaitAsync(stop.Token);
        Assert.False(workers.TryStart(_ => Task.CompletedTask)); // CONNECT 回执仍未写出。
        Assert.Empty(registry.Active());
        Assert.Null(registry.Start(user, "198.51.100.9", out var busy));
        Assert.Equal(TunnelAdmission.PoolExhausted, busy);
        int accepts = 0;
        var holding = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        ValueTask<Socket> Accept(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Interlocked.Increment(ref accepts);
            return ValueTask.FromResult(new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified));
        }
        async Task Handle(Socket client, Action established)
        {
            using (client) await holding.Task;
        }
        using var canceled = new CancellationTokenSource();
        var waiting = workers.AcceptAndStartAsync(Accept, Handle, canceled.Token);
        await canceled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        var next = workers.AcceptAndStartAsync(Accept, Handle, stop.Token);
        Assert.False(next.IsCompleted);
        Assert.Equal(0, accepts);
        output.Allow.SetResult();
        await online.Task.WaitAsync(stop.Token);
        await next.WaitAsync(stop.Token);
        Assert.Equal(1, accepts); // 首个连接转在线后，只接受一个新的握手。
        await stop.CancelAsync();
        await ended.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.False(workers.TryStart(_ => Task.CompletedTask)); // 先前已在线的连接退出不能重复释放。
        await input.Writer.CompleteAsync();
        holding.SetResult();
        await workers.DrainAsync().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Empty(registry.Active());
        Assert.True(workers.TryStart(_ => Task.CompletedTask));
    }

    [Fact]
    public async Task MultipleTunnelsKeepTheirOwnGroupSnapshotAcrossRenameAndDisconnect()
    {
        long id = 0;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref id), (_, _, _) => { }, (_, _) => { }, () => { });
        var a = Group;
        var b = a with { Id = "12", Name = "second", AddressPool = "10.51.0.0/29" };
        var inA = Assert.IsType<TunnelConnection>(registry.Start(User with { Group = a }, "source", out _));
        var otherA = Assert.IsType<TunnelConnection>(registry.Start(User with { Group = a }, "source", out _));
        var inB = Assert.IsType<TunnelConnection>(registry.Start(User with { Group = b }, "source", out _));
        var renamed = User with { Group = a with { Name = "renamed", Revision = 2 } };
        var disconnect = registry.Disconnect(inA.Info.Id, "synthetic");
        var fresh = Assert.IsType<TunnelConnection>(registry.Start(renamed, "source", out _));
        Assert.NotEqual(inA.Info.Address, fresh.Info.Address); // 断开尚未完成，旧租约仍保留。
        Assert.Equal(otherA.Info.GroupId, fresh.Info.GroupId);
        Assert.Equal(a.Name, otherA.Info.GroupName);
        Assert.Equal("renamed", fresh.Info.GroupName);
        await registry.FinishAsync(inA);
        Assert.True(await disconnect!);
        await registry.FinishAsync(otherA);
        Assert.Equal(new[] { inB.Info.Id, fresh.Info.Id }, registry.Active().Select(s => s.Id));
        await registry.FinishAsync(fresh);
        await registry.FinishAsync(inB);
        Assert.Empty(registry.Active());
    }

    [Fact]
    public async Task ParallelAdmissionsGetDistinctLeasesAndFailuresReleaseReservations()
    {
        long id = 0;
        int failFirst = 1;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref id), (_, _, _) =>
        {
            if (Interlocked.Exchange(ref failFirst, 0) == 1) throw new IOException("synthetic");
        }, (_, _) => { }, () => { });
        var a = Group with { AddressPool = "10.50.0.0/28" };
        var b = a with { Id = "13", Name = "second", AddressPool = "10.52.0.0/27" };
        Assert.Throws<IOException>(() => registry.Start(User with { Group = a }, "source", out _));
        var attempts = await Task.WhenAll(Enumerable.Range(0, 64).Select(i => Task.Run(() =>
        {
            var candidate = User with { Group = i % 2 == 0 ? a : b };
            var tunnel = registry.Start(candidate, "source", out var admission);
            return (tunnel, admission);
        })));
        var accepted = attempts.Where(x => x.tunnel != null).Select(x => x.tunnel!).ToArray();
        Assert.Equal(13, accepted.Count(c => c.Group.Id == a.Id));
        Assert.Equal(29, accepted.Count(c => c.Group.Id == b.Id));
        Assert.Equal(accepted.Length, accepted.Select(c => c.Info.Address).Distinct().Count());
        Assert.All(attempts.Where(result => result.tunnel == null), result => Assert.Equal(TunnelAdmission.PoolExhausted, result.admission));
        await Task.WhenAll(accepted.Select(registry.FinishAsync));
        Assert.Empty(registry.Active());
        var retry = Assert.IsType<TunnelConnection>(registry.Start(User with { Group = a }, "source", out _));
        await registry.FinishAsync(retry);
    }

    [Fact]
    public async Task RejectedAndInterruptedConnectsReleaseAdmissionAndExposeDistinctReasons()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var tun = new MemoryDevice();
        var group = Group with { AddressPool = "10.50.0.0/30" };
        var endings = new List<string>();
        long sequence = 0;
        var registry = new TunnelRegistry(() => ++sequence, (_, _, _) => { }, (_, why) => endings.Add(why), () => { });
        VpnIdentity Identity(string username) => new(username, username, group);
        var endpoint = new VpnEndpoint(new("Portal", 443, "test.invalid", "", 1), () => [group.Name],
            (name, _, _, _) => Identity(name), (id, _) => Identity(id), tun, registry);
        var workers = new ConnectionWorkers(1);
        var active = Assert.IsType<TunnelConnection>(registry.Start(Identity("21"), "source", out _));
        using var denied = new MemoryStream();
        Assert.Null(await Connect("invalid", denied));
        Assert.StartsWith("HTTP/1.1 401", Encoding.ASCII.GetString(denied.ToArray()));
        using var full = new MemoryStream();
        Assert.Null(await Connect(await LoginTicket(endpoint, "22", group.Name, stop.Token), full));
        Assert.Contains("X-Reason: Address pool exhausted", Encoding.ASCII.GetString(full.ToArray()));
        await registry.FinishAsync(active);
        using var failed = new FailedConnectOutput();
        Assert.IsType<IOException>(await Connect(await LoginTicket(endpoint, "22", group.Name, stop.Token), failed));
        Assert.Empty(registry.Active());
        Assert.Contains("connect-response-incomplete", endings);
        Assert.True(workers.TryStart(_ => Task.CompletedTask));
        var retry = Assert.IsType<TunnelConnection>(registry.Start(Identity("22"), "source", out _));
        await registry.FinishAsync(retry);

        async Task<Exception?> Connect(string ticket, Stream output)
        {
            Exception? failure = null;
            bool established = false;
            Assert.True(workers.TryStart(async release =>
            {
                using var input = new MemoryStream(ConnectRequest(ticket));
                try
                {
                    await endpoint.ServeAuthenticatedAsync(input, output, "198.51.100.8", stop.Token,
                        established: () => { established = true; release(); });
                }
                catch (Exception ex) { failure = ex; }
            }));
            await workers.DrainAsync().WaitAsync(stop.Token);
            Assert.False(established);
            return failure;
        }
    }

    [Fact]
    public async Task AuditGlobalBufferBudgetMarksOnlyAffectedSessionsAndReleasesCapacity()
    {
        var batches = new List<SessionAuditBatch>();
        var audit = new SessionResourceAudit(new FakeClock(), batches.Add, _ => { }, keysPerSession: 10, maxBufferedKeys: 1);
        var first = audit.Start("1");
        var second = audit.Start("2");
        var packet = Packet("10.50.0.2", "10.9.0.11");
        first.Record(packet);
        second.Record(packet);
        Assert.True(await audit.FinishAsync(first));
        second.Record(packet);
        Assert.False(await audit.FinishAsync(second));
        Assert.Equal(1, audit.Status().DroppedPackets);
        Assert.Single(batches, batch => batch.SessionId == "2" && batch.HasGap && batch.Resources.Count == 1);
    }

    private static async Task<string> LoginTicket(VpnEndpoint endpoint, string username, string group, CancellationToken stop,
        string password = "synthetic")
    {
        string body = new XElement("config-auth", new XAttribute("type", "auth-reply"), new XElement("group-select", group),
            new XElement("auth", new XElement("username", username), new XElement("password", password))).ToString(SaveOptions.DisableFormatting);
        string login = $"POST /auth HTTP/1.1\r\nConnection: close\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n\r\n{body}";
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(login));
        using var output = new MemoryStream();
        await endpoint.ServeAuthenticatedAsync(input, output, "198.51.100.8", stop);
        output.Position = 0;
        var (_, xml) = await ReadHttpAsync(output, stop);
        return XDocument.Parse(xml).Descendants("session-token").Single().Value;
    }

    private static byte[] ConnectRequest(string ticket) =>
        Encoding.ASCII.GetBytes($"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn={ticket}\r\n\r\n");

    private sealed class BlockingConnectOutput : MemoryStream
    {
        internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Allow = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Entered.TrySetResult();
            await Allow.Task.WaitAsync(cancellationToken);
            await base.WriteAsync(buffer, cancellationToken);
        }
    }

    private sealed class FailedConnectOutput : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException(new IOException("synthetic interrupted CONNECT"));
    }
}
