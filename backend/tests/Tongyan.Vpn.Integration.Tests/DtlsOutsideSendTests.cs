using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Xunit;
using static Tongyan.Vpn.Daemon.Service.impl.OpenSslDtlsNative;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class OpenSslDtlsPeerTests
{
    [NativeDtlsFact]
    public async Task OnlyAuthenticatedHotPathSynIsClampedBeforeTunWrite()
    {
        // 同一条合成 SYN 的独立校验和向量。租约为 10.50.0.2，目标在获准的 10.9.0.0/16 内。
        byte[] syn = Convert.FromHexString("4500002c00004000400626850a3200020a09000bafc801bb00000000000000006002ffffd25b0000020405b4");
        byte[] clamped = Convert.FromHexString("4500002c00004000400626850a3200020a09000bafc801bb00000000000000006002ffffd2bf000002040550");
        foreach (bool hotPath in new[] { false, true })
        {
            byte[] id = RandomNumberGenerator.GetBytes(32), key = RandomNumberGenerator.GetBytes(48);
            var server = OpenSslDtlsPeer.TryCreate(id, key)!;
            using var client = new Client(id, key);
            CryptographicOperations.ZeroMemory(key);
            byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize], plain = new byte[wire.Length];
            Assert.True(Connect(server, client, wire));
            var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
            var session = registry.Start(MemoryTunnelTests.User, "local-test", out _)!;
            using var device = new MemoryTunnelTests.MemoryDevice();
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            await using var channel = new DtlsTrialChannel(socket, server, IPAddress.Loopback, id, session, registry,
                device, long.MaxValue, default, 443, hotPath, new(socket.Send, socket.Poll));
            byte[] data = [0, .. syn];
            Assert.Equal(data.Length, SSL_write(client.Ssl, in data[0], data.Length));
            int count = BIO_read(client.Wire, ref wire[0], wire.Length);
            Assert.InRange(count, 1, wire.Length);
            wire[count - 1] ^= 1;
            Assert.True(channel.ProcessDatagram(wire.AsSpan(0, count), plain, 0));
            Assert.Equal(0L, channel.Snapshot().MssClampedSynPackets);
            Assert.False(device.Written.Reader.TryRead(out _));
            wire[count - 1] ^= 1;
            Assert.True(channel.ProcessDatagram(wire.AsSpan(0, count), plain, 0));
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            Assert.Equal(hotPath ? clamped : syn, await device.Written.Reader.ReadAsync(deadline.Token));
            Assert.Equal(1400, channel.Snapshot().NegotiatedMtu);
            Assert.Equal(hotPath ? 1L : 0L, channel.Snapshot().MssClampedSynPackets);
            await registry.FinishAsync(session);
        }
    }

    [NativeDtlsFact]
    public async Task PendingUdpSendAllowsUplinkAndOrdersDpdFallbackAndClose()
    {
        foreach (bool batch in new[] { false, true })
        foreach (string action in new[] { "dpd", "fallback", "close" })
        {
            using var entered = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            var sent = new List<byte[]>();
            int Send(ReadOnlySpan<byte> data, SocketFlags flags, out SocketError error)
            {
                entered.Set();
                if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
                sent.Add(data.ToArray());
                error = SocketError.Success;
                return data.Length;
            }
            int SendMany(ReadOnlySpan<byte> buffers, int stride, ReadOnlySpan<int> lengths, out SocketError error)
            {
                for (int i = 0; i < lengths.Length; i++)
                    Send(buffers.Slice(i * stride, lengths[i]), SocketFlags.None, out _);
                error = SocketError.Success;
                return lengths.Length;
            }

            byte[] id = RandomNumberGenerator.GetBytes(32), key = RandomNumberGenerator.GetBytes(48);
            var server = OpenSslDtlsPeer.TryCreate(id, key)!;
            using var client = new Client(id, key);
            CryptographicOperations.ZeroMemory(key);
            byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize], plain = new byte[wire.Length];
            Assert.True(Connect(server, client, wire));
            var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
            var session = registry.Start(MemoryTunnelTests.User, "local-test", out _)!;
            using var device = new MemoryTunnelTests.MemoryDevice();
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            var channel = new DtlsTrialChannel(socket, server, IPAddress.Loopback, id, session, registry, device,
                long.MaxValue, default, 443, batch ? 2 : 1, new(Send, (_, _) => true, SendMany));
            bool closed = false;
            try
            {
                byte[] keepalive = Encrypt([7]);
                Assert.True(channel.ProcessDatagram(keepalive, plain, 0));
                var down = Task.Run(() =>
                {
                    if (!batch) return channel.TrySendData([10, 20, 30]);
                    DtlsSendResult[] results = new DtlsSendResult[2];
                    channel.SendBatch([new byte[] { 10, 20, 30 }, new byte[] { 40, 50 }], results);
                    Assert.All(results, result => Assert.Equal(DtlsSendResult.Sent, result));
                    return results[0];
                });
                Assert.True(entered.Wait(TimeSpan.FromSeconds(3)));
                // 发送模拟器仍未返回，此时已认证上行记录必须能够完成 SSL_read。
                byte[] next = Encrypt([7]);
                Assert.True(await Task.Run(() => channel.ProcessDatagram(next, plain, 0)).WaitAsync(TimeSpan.FromSeconds(2)));
                using var started = new ManualResetEventSlim();
                byte[] dpd = Encrypt([3, 8, 9]);
                var other = Task.Run(async () =>
                {
                    started.Set();
                    switch (action)
                    {
                        case "dpd": Assert.True(channel.ProcessDatagram(dpd, plain, 0)); break;
                        case "fallback": channel.ObserveTlsData(); break;
                        case "close": await channel.DisposeAsync(); break;
                    }
                });
                Assert.True(started.Wait(TimeSpan.FromSeconds(2)));
                try { await Assert.ThrowsAsync<TimeoutException>(() => other.WaitAsync(TimeSpan.FromMilliseconds(40))); }
                finally { release.Set(); }
                Assert.Equal(DtlsSendResult.Sent, await down.WaitAsync(TimeSpan.FromSeconds(2)));
                await other.WaitAsync(TimeSpan.FromSeconds(2));
                closed = action == "close";
                int dataRecords = batch ? 2 : 1;
                Assert.Equal(dataRecords + (action == "dpd" ? 1 : 0), sent.Count);
                CheckPlain(sent[0], [0, 10, 20, 30]);
                if (batch) CheckPlain(sent[1], [0, 40, 50]);
                if (action == "dpd") CheckPlain(sent[dataRecords], [4, 8, 9]);
                else Assert.Equal(DtlsSendResult.UseTls, channel.TrySendData([42]));
                var s = channel.Snapshot().Send!;
                Assert.Equal(batch ? 0 : 1, s.SampledSendCalls);
                Assert.Equal(0, s.SocketSendInsideTotalUs);
                if (batch) Assert.Equal(1, channel.Snapshot().BatchPreparation!.SampledDataCalls);
                else Assert.True(s.SocketSendOutsideTotalUs > s.GateHeldTotalUs);
            }
            finally
            {
                release.Set();
                if (!closed) await channel.DisposeAsync();
                await registry.FinishAsync(session);
            }

            byte[] Encrypt(byte[] data)
            {
                Assert.Equal(data.Length, SSL_write(client.Ssl, in data[0], data.Length));
                int n = BIO_read(client.Wire, ref wire[0], wire.Length);
                Assert.InRange(n, 1, wire.Length);
                return wire[..n];
            }
            void CheckPlain(byte[] datagram, byte[] expected)
            {
                Assert.Equal(datagram.Length, BIO_write(client.Wire, in datagram[0], datagram.Length));
                Assert.Equal(expected.Length, SSL_read(client.Ssl, ref plain[0], plain.Length));
                Assert.Equal(expected, plain[..expected.Length]);
            }
        }
    }

    [Theory]
    [InlineData(SocketError.WouldBlock, false)]
    [InlineData(SocketError.NoBufferSpaceAvailable, false)]
    [InlineData(SocketError.NetworkUnreachable, true)]
    public void PressureRetryStopsAtSecondAttempt(SocketError second, bool fatal)
    {
        int calls = 0;
        int Send(ReadOnlySpan<byte> bytes, SocketFlags flags, out SocketError error)
        {
            error = ++calls == 1 ? SocketError.WouldBlock : second;
            return 0;
        }
        var sender = new DtlsWireSender(Send, (_, _) => true);
        var timings = new DtlsSendTimings();
        var sample = timings.BeginData(1);
        Assert.Equal(fatal ? DtlsSendResult.UseTls : DtlsSendResult.Dropped, sender.Send([42], ref sample, true));
        sample.Complete();
        var snapshot = timings.Snapshot();
        Assert.Equal(2, snapshot.SampledSendCalls);
        Assert.Equal(1, snapshot.SampledPollCalls);
        Assert.Equal(0, snapshot.SocketPollInsideTotalUs);
        Assert.Equal(snapshot.SocketPollTotalUs, snapshot.SocketPollOutsideTotalUs);
        Assert.Equal(fatal, sender.Failure != null);
    }

    [Theory]
    [InlineData(SocketError.Success, true, false, 1, 0, null)]
    [InlineData(SocketError.WouldBlock, true, false, 2, 1, null)]
    [InlineData(SocketError.WouldBlock, false, false, 1, 1, null)]
    [InlineData(SocketError.WouldBlock, true, true, 1, 1, "socket-poll-failed")]
    [InlineData(SocketError.MessageSize, true, false, 1, 0, "socket-message-size")]
    public void SocketPressureRetriesSameCiphertextAndFatalErrorsStopFollowers(SocketError first,
        bool writable, bool failPoll, int expectedCalls, int expectedPolls, string? failure)
    {
        int calls = 0;
        byte[] cipher = [2, 4, 8, 16];
        int Send(ReadOnlySpan<byte> bytes, SocketFlags flags, out SocketError error)
        {
            Assert.True(bytes.SequenceEqual(cipher));
            error = ++calls == 1 ? first : SocketError.Success;
            return error == SocketError.Success ? bytes.Length : 0;
        }
        bool Poll(int budget, SelectMode mode)
        {
            Assert.Equal(1000, budget);
            Assert.Equal(SelectMode.SelectWrite, mode);
            return failPoll ? throw new SocketException((int)SocketError.ConnectionReset) : writable;
        }
        var sender = new DtlsWireSender(Send, Poll);
        var timings = new DtlsSendTimings();
        var sample = timings.BeginData(3);
        var expected = failure != null ? DtlsSendResult.UseTls :
            first == SocketError.WouldBlock && !writable ? DtlsSendResult.Dropped : DtlsSendResult.Sent;
        Assert.Equal(expected, sender.Send(cipher, ref sample, true));
        sample.Complete();
        Assert.Equal(expectedCalls, calls);
        Assert.Equal(failure, sender.Failure);
        Assert.Equal(expectedPolls, timings.Snapshot().SampledPollCalls);
        Assert.Equal(expectedPolls, sender.PressureEvents);
        DtlsSendTimings.Sample ignored = default;
        Assert.Equal(failure == null ? DtlsSendResult.Sent : DtlsSendResult.UseTls, sender.Send(cipher, ref ignored, true));
        Assert.Equal(expectedCalls + (failure == null ? 1 : 0), calls);
    }
}
