using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;
using static Tongyan.Vpn.Shared.Models.SecurityReasons;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class SecurityAdmissionTests
{
    private const string Source = "192.0.2.1";

    [Fact]
    public async Task PublicSocketUsesActualPeerAndRejectsTheRestoredBanBeforeTls()
    {
        const string other = "198.51.100.7";
        const string target = "/admin?ticket=example%2Bvalue#section";
        var events = new ConcurrentQueue<SecurityEventInput>();
        using var listen = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listen.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listen.Listen(4);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        using var leaf = VpnStore.CreateSelfSigned("unit.test");
        var context = SslStreamCertificateContext.Create(leaf, null, offline: true);
        await using (var admission = Create(() => State(other), events))
        {
            using var peer = new TcpClient(AddressFamily.InterNetwork);
            await peer.ConnectAsync((IPEndPoint)listen.LocalEndPoint!, token);
            using var socket = await listen.AcceptAsync(token);
            var server = Endpoint(admission).ServeAsync(socket, () => context, token);
            await using var client = new SslStream(peer.GetStream(), false, (_, certificate, _, errors) =>
                certificate?.GetCertHashString(HashAlgorithmName.SHA256) == leaf.GetCertHashString(HashAlgorithmName.SHA256) &&
                (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0);
            await client.AuthenticateAsClientAsync("unit.test").WaitAsync(token);
            await client.WriteAsync(Encoding.ASCII.GetBytes($"GET {target} HTTP/1.1\r\n" +
                $"X-Forwarded-For: {other}\r\nForwarded: for={other}\r\nX-Real-IP: {other}\r\n" +
                "Authorization: Bearer synthetic-header\r\nCookie: webvpn=synthetic-cookie\r\n\r\n"), token);
            using var reader = new BufferedStream(client);
            var (headers, _) = await MemoryTunnelTests.ReadHttpAsync(reader, token);
            Assert.Equal("HTTP/1.1 404 Not Found", headers[0]);
            await server;
        }
        var captured = Assert.Single(events).Event;
        Assert.Equal("127.0.0.1", captured.SourceIp);
        Assert.Equal(target, captured.RequestTarget);
        Assert.Equal(UnsupportedRequest, captured.ReasonCode);
        Assert.True(captured.CountsForBan);

        await using var restored = Create(() => State(IPAddress.Loopback.ToString()), events);
        using var blocked = new TcpClient(AddressFamily.InterNetwork);
        await blocked.ConnectAsync((IPEndPoint)listen.LocalEndPoint!, token);
        using var blockedSocket = await listen.AcceptAsync(token);
        bool selectedCertificate = false;
        await Endpoint(restored).ServeAsync(blockedSocket, () => { selectedCertificate = true; return context; }, token);
        Assert.False(selectedCertificate);
        Assert.Equal(0, await blocked.GetStream().ReadAsync(new byte[1], token));
        Assert.Single(events);
    }

    [Fact]
    public async Task PersistedWindowCountsAndNewBanDriveTheEndpointAfterRestarts()
    {
        string directory = Directory.CreateTempSubdirectory("vpn-security-ingress-").FullName;
        var store = new VpnStore(directory, workerId: 2);
        store.Migrate();
        await using (var admission = Start(store))
        {
            var endpoint = Endpoint(admission);
            for (int i = 0; i < 4; i++)
                Assert.StartsWith("HTTP/1.1 404 Not Found", await RequestAsync(endpoint, "GET /unknown-entry HTTP/1.1\r\n\r\n"));
        }
        Assert.Empty(store.ListSecurityBans(null, 1, 10).Items);
        Assert.Equal(4, store.ListSecurityEvents(Source, 1, 10).Total);

        await using (var restarted = Start(new VpnStore(directory, workerId: 2)))
        {
            var endpoint = Endpoint(restarted);
            Assert.False(restarted.IsBlocked(Source));
            Assert.StartsWith("HTTP/1.1 404 Not Found", await RequestAsync(endpoint, "GET /unknown-entry HTTP/1.1\r\n\r\n"));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (!restarted.IsBlocked(Source)) await Task.Delay(10, timeout.Token);
            Assert.StartsWith("HTTP/1.1 403 Forbidden", await RequestAsync(endpoint, "GET /auth HTTP/1.1\r\nConnection: close\r\n\r\n"));
        }
        var ban = Assert.Single(store.ListSecurityBans(Source, 1, 10).Items);
        Assert.Equal(5, ban.TriggerCount);
        Assert.Equal(store.ListSecurityEvents(Source, 1, 10).Items[0].Id, ban.TriggerEventId);

        await using var recovered = Start(new VpnStore(directory, workerId: 2));
        Assert.True(recovered.IsBlocked(Source));

        static SecurityAdmission Start(VpnStore store) => new(TimeProvider.System, store.ReadSecurityState,
            store.ReadSecurityVersion, store.WriteSecurityEvents, store.NewSecurityEventId, _ => { });
    }

    [Fact]
    public async Task AFailedTlsHandshakeHasNoRequestTargetAndDoesNotCountForBan()
    {
        var events = new ConcurrentQueue<SecurityEventInput>();
        await using (var admission = Create(() => State(), events))
        {
            using var input = new MemoryStream("GET /plain HTTP/1.1\r\n\r\n"u8.ToArray());
            using var leaf = VpnStore.CreateSelfSigned("unit.test");
            var context = SslStreamCertificateContext.Create(leaf, null, offline: true);
            var error = await Record.ExceptionAsync(() => Endpoint(admission).ServeTlsAsync(input, Source, () => context, default));
            Assert.True(error is AuthenticationException or IOException);
        }
        var item = Assert.Single(events).Event;
        Assert.Equal(Source, item.SourceIp);
        Assert.Equal("vpn-tls", item.Entry);
        Assert.Null(item.RequestTarget);
        Assert.False(item.CountsForBan);
    }

    [Fact]
    public async Task DownloadsAndVpnNegotiationKeepTheirExistingResponses()
    {
        var events = new ConcurrentQueue<SecurityEventInput>();
        await using (var admission = Create(() => State(), events))
        {
            var endpoint = Endpoint(admission, name => name == "sample.pkg" ? new MemoryStream([42]) : null);
            Assert.StartsWith("HTTP/1.1 200 OK", await RequestAsync(endpoint, "GET /?platform=linux HTTP/1.1\r\nAccept: text/html\r\n\r\n"));
            Assert.StartsWith("HTTP/1.1 200 OK", await RequestAsync(endpoint, "GET /favicon.ico HTTP/1.1\r\n\r\n"));
            Assert.StartsWith("HTTP/1.1 200 OK", await RequestAsync(endpoint, "HEAD /sharefile/sample.pkg?v=1 HTTP/1.1\r\n\r\n"));
            Assert.StartsWith("HTTP/1.1 200 OK", await RequestAsync(endpoint, "GET /auth HTTP/1.1\r\nConnection: close\r\n\r\n"));
        }
        Assert.Empty(events);
    }

    [Fact]
    public async Task InvalidHttpAndAuthenticationCaptureOnlyTheRequestTarget()
    {
        const string malformed = "/records?z=中%2b#part";
        const string body = "<config-auth type=\"auth-reply\"><group-select>test</group-select><auth>" +
                            "<username>untrusted-user</username><password>synthetic-password</password></auth></config-auth>";
        var events = new ConcurrentQueue<SecurityEventInput>();
        await using (var admission = Create(() => State(), events))
        {
            var endpoint = Endpoint(admission);
            await Assert.ThrowsAsync<InvalidDataException>(() => RequestAsync(endpoint,
                $"GET {malformed} HTTP/1.1\r\nmalformed-header\r\n\r\n"));
            Assert.StartsWith("HTTP/1.1 401 Unauthorized", await RequestAsync(endpoint,
                $"POST /auth HTTP/1.1\r\nCookie: webvpn=synthetic-cookie\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
            Assert.StartsWith("HTTP/1.1 404 Not Found", await RequestAsync(endpoint,
                "GET /sharefile/missing.pkg?v=2 HTTP/1.1\r\n\r\n"));
            Assert.StartsWith("HTTP/1.1 401 Unauthorized", await RequestAsync(endpoint,
                "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn=invalid-ticket\r\n\r\n"));
        }
        Assert.Collection(events.Select(item => item.Event),
            item => Verify(item, HttpInvalidRequest, malformed, "vpn-http"),
            item => Verify(item, VpnAuthFailed, "/auth", "vpn-http"),
            item => Verify(item, DownloadNotFound, "/sharefile/missing.pkg?v=2", "vpn-http"),
            item => Verify(item, VpnTicketInvalid, "/CSCOSSLC/tunnel", "cstp"));

        static void Verify(SecurityEvent ev, string reason, string target, string entry)
        {
            Assert.Equal(Source, ev.SourceIp);
            Assert.Equal(target, ev.RequestTarget);
            Assert.Equal(reason, ev.ReasonCode);
            Assert.Equal(entry, ev.Entry);
            Assert.True(ev.CountsForBan);
        }
    }

    [Fact]
    public async Task NewHttpRequestsOnAnExistingAuthenticationConnectionAreBlocked()
    {
        var events = new ConcurrentQueue<SecurityEventInput>();
        var saved = State();
        await using (var admission = Create(() => saved, events))
        {
            var endpoint = Endpoint(admission);
            using var input = new MemoryStream("GET /auth HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\nAccept: text/html\r\n\r\n"u8.ToArray());
            using var output = new ApplyAfterFirstWrite(() =>
            {
                saved = State(Source);
                admission.Refresh();
            });
            await endpoint.ServeAuthenticatedAsync(input, output, Source, default);
            string response = Encoding.UTF8.GetString(output.ToArray());
            Assert.StartsWith("HTTP/1.1 200 OK", response);
            Assert.Contains("HTTP/1.1 403 Forbidden", response);
            Assert.DoesNotContain("<!DOCTYPE html>", response, StringComparison.OrdinalIgnoreCase);
        }
        Assert.Empty(events);
    }

    [Fact]
    public async Task UnknownDatagramAndUnknownIpCannotTriggerABan()
    {
        var events = new ConcurrentQueue<SecurityEventInput>();
        await using (var admission = Create(() => State(), events))
        {
            admission.ObserveUnknownDatagram(IPAddress.Parse("::ffff:192.0.2.1"));
            admission.ObserveUnknownDatagram(IPAddress.Parse("2001:db8::2"));
            admission.Record("unknown", "vpn-http", UnsupportedRequest, "/");
        }
        Assert.Collection(events.Select(item => item.Event),
            item =>
            {
                Assert.Equal(Source, item.SourceIp);
                Assert.Equal(DtlsUnverifiedDatagram, item.ReasonCode);
                Assert.False(item.CountsForBan);
            },
            item =>
            {
                Assert.Null(item.SourceIp);
                Assert.False(item.CountsForBan);
            });
    }

    [Fact]
    public async Task QueueIsBoundedAndRetriesTheSameEventBeforeApplyingTheNewBan()
    {
        var saved = State();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        var attempted = new ConcurrentQueue<SecurityEventInput>();
        var reported = new ConcurrentQueue<string>();
        int attempt = 0;
        var admission = new SecurityAdmission(TimeProvider.System, () => Volatile.Read(ref saved),
            () => (1, Volatile.Read(ref saved).BanGeneration), (batch, _) =>
            {
                attempted.Enqueue(Assert.Single(batch));
                if (++attempt == 1)
                {
                    entered.SetResult();
                    Assert.True(release.Wait(TimeSpan.FromSeconds(4)));
                    throw new IOException("合成写入失败");
                }
                Volatile.Write(ref saved, State(Source));
                return true;
            }, IdFactory(), reported.Enqueue, capacity: 1, retryDelay: TimeSpan.Zero);
        await using (admission)
        {
            admission.Record(Source, "vpn-http", UnsupportedRequest, "/first");
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(4));
            try
            {
                admission.Record(Source, "vpn-http", UnsupportedRequest, "/dropped");
                var status = admission.Status();
                Assert.Equal(1, status.QueueDepth);
                Assert.Equal(1, status.DroppedEvents);
                Assert.False(admission.IsBlocked(Source));
            }
            finally { release.Set(); }
        }
        var drained = admission.Status();
        Assert.Equal(1, drained.AppliedBanGeneration);
        Assert.Equal(0, drained.QueueDepth);
        Assert.Equal(1, drained.WriteFailures);
        Assert.Equal(1, drained.DroppedEvents);
        Assert.NotNull(drained.LastSuccessAt);
        Assert.Equal(["queue-full", "write-failed"], reported);
        Assert.True(admission.IsBlocked(Source));
        Assert.Equal(2, attempted.Count);
        Assert.Equal(attempted.First(), attempted.Last());
    }

    private static VpnEndpoint Endpoint(SecurityAdmission admission, Func<string, Stream?>? open = null) =>
        new(new("Test", 443, "unit.test", "", 1), () => ["test"], (_, _, _, _) => null, (_, _) => null,
            null!, new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }),
            openClientDownload: open, security: admission);

    private static SecurityAdmission Create(Func<SecurityState> state, ConcurrentQueue<SecurityEventInput> seen) =>
        new(TimeProvider.System, state, () => (state().Rule.Revision, state().BanGeneration), (batch, _) =>
        {
            foreach (var ev in batch) seen.Enqueue(ev);
            return false;
        }, IdFactory(), _ => { });

    private static SecurityState State(string? blocked = null) =>
        new(new(120, 5, 1), blocked == null ? 0 : 1,
            blocked == null ? new Dictionary<string, string>() : new Dictionary<string, string> { [blocked] = "99" },
            new Dictionary<string, string>());

    private static Func<string> IdFactory()
    {
        int next = 0;
        return () => Interlocked.Increment(ref next).ToString(CultureInfo.InvariantCulture);
    }

    private static async Task<string> RequestAsync(VpnEndpoint endpoint, string raw)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(raw));
        using var output = new MemoryStream();
        await endpoint.ServeAuthenticatedAsync(input, output, Source, default);
        return Encoding.UTF8.GetString(output.ToArray());
    }

    private sealed class ApplyAfterFirstWrite(Action apply) : MemoryStream
    {
        private bool applied;

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var written = base.WriteAsync(buffer, cancellationToken);
            if (!applied)
            {
                applied = true;
                apply();
            }
            return written;
        }
    }
}
