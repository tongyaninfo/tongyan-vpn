using System.Security.Cryptography;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    private static (VpnStore Store, UserInfo Member, UserRequest Request) CreateMultiLoginAccount()
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-login-").FullName);
        store.Migrate();
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        store.Setup(new("Portal", 443, "operator", secret));
        var group = new GroupRequest("office", "10.50.0.0/29", [], [], ["10.9.0.0/16"], 30, false, 1400, true);
        var office = store.SaveGroup(null, group, "operator");
        var field = store.SaveGroup(null, group with { Name = "field", AddressPool = "10.51.0.0/29" }, "operator");
        var request = new UserRequest("member", "User", true, [office.Id, field.Id], secret);
        return (store, store.SaveUser(null, request, "operator"), request);
    }

    [Fact]
    public async Task OnlyOneConcurrentConnectSucceedsAcrossGroupsWhenMultiLoginIsDisabled()
    {
        var (store, member, input) = CreateMultiLoginAccount();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        using var tun = new MemoryDevice();
        using var starts = new Barrier(2);
        using var refusal = new ManualResetEventSlim();
        bool racing = true;
        long seq = 0;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref seq), (session, policy, user) =>
        {
            // 两次 CONNECT 都已完成票据和组复核，分别预留了地址，同时进入租约事务。
            if (racing) starts.SignalAndWait(token);
            store.StartTunnel(session, policy, user);
        }, store.EndTunnel, () => throw new IOException("Failed to release the lease."));
        var endpoint = new VpnEndpoint(store.GetSettings()!, store.GetVpnGroups, store.AuthenticateVpn, store.ValidateVpnAccess, tun, registry);
        Task<string> Ticket(string group) => LoginTicket(endpoint, member.Username, group, token, input.Password!);
        var firstTicket = await Ticket("office");
        var secondTicket = await Ticket("field");
        store.SaveUser(member.Id, input with { Password = null, Revision = member.Revision, AllowMultiLogin = false }, "operator");

        async Task<List<string>> Connect(string ticket)
        {
            using var inputStream = new MemoryStream();
            inputStream.Write(ConnectRequest(ticket));
            inputStream.Write(CstpCodec.Encode(CstpFrameType.Disconnect, []));
            inputStream.Position = 0;
            using var output = new MemoryStream();
            await endpoint.ServeAuthenticatedAsync(inputStream, output, "198.51.100.8", token,
                established: () => { if (racing) refusal.Wait(token); });
            output.Position = 0;
            var (headers, _) = await ReadHttpAsync(output, token);
            if (headers[0] == "HTTP/1.1 409 Conflict") refusal.Set();
            return headers;
        }

        var replies = await Task.WhenAll(Task.Run(() => Connect(firstTicket)), Task.Run(() => Connect(secondTicket)));
        Assert.Single(replies, headers => headers[0] == "HTTP/1.1 200 CONNECTED");
        var rejected = Assert.Single(replies, headers => headers[0] == "HTTP/1.1 409 Conflict");
        Assert.Contains("X-Reason: Account already connected", rejected);
        Assert.Single(store.ListHistory().Items);
        Assert.Empty(registry.Active());
        racing = false;

        // 持久租约已写入，但 CONNECT 回执写失败。收尾释放后，同账号可再次连接。
        using var failedInput = new MemoryStream(ConnectRequest(await Ticket("office")));
        using var failedOutput = new FailedConnectOutput();
        await Assert.ThrowsAsync<IOException>(() => endpoint.ServeAuthenticatedAsync(failedInput, failedOutput, "198.51.100.8", token));
        Assert.Contains(store.ListHistory().Items, row => row.Reason == "connect-response-incomplete" && row.EndedAt.HasValue);
        Assert.Equal("HTTP/1.1 200 CONNECTED", (await Connect(await Ticket("field")))[0]);
    }

    [Fact]
    public async Task MultiLoginChangesApplyToNewLeasesWithoutDisconnectingExistingDevices()
    {
        var (store, member, input) = CreateMultiLoginAccount();
        var colleague = store.SaveUser(null, input with { Username = "colleague", AllowMultiLogin = false }, "operator");
        long seq = 0;
        var registry = new TunnelRegistry(() => ++seq, (s, p, u) => store.StartTunnel(s, p, u), store.EndTunnel,
            () => throw new IOException("Failed to release the lease."));
        TunnelConnection Start(UserInfo who, string group, string source = "198.51.100.8") => Assert.IsType<TunnelConnection>(
            registry.Start(store.ValidateVpnAccess(who.Id, group)!, source, out _));
        void Denied(string group) => Assert.Equal("ACCOUNT_ALREADY_CONNECTED",
            Assert.Throws<StoreFault>(() => Start(member, group, "203.0.113.41")).Code);
        void Save(bool allow) => member = store.SaveUser(member.Id,
            input with { Revision = member.Revision, Password = null, AllowMultiLogin = allow }, "operator");

        var a = Start(member, "office");
        var b = Start(member, "field");
        Save(false);
        registry.CheckAuthorization(store.GetActivePeerAccess);
        Assert.Equal(2, registry.Active().Length);
        Assert.False(a.Stop.IsCancellationRequested || b.Stop.IsCancellationRequested);
        var other = Start(colleague, "office");
        Denied("office");
        await registry.FinishAsync(a);
        Denied("office");
        Denied("field");
        await registry.FinishAsync(b);
        var current = Start(member, "field");
        Denied("field");
        Save(true);
        var extra = Start(member, "field");
        await registry.FinishAsync(current);
        await registry.FinishAsync(extra);
        await registry.FinishAsync(other);
        Assert.Empty(registry.Active());
        Assert.Equal(5, store.ListHistory().Total);
    }
}
