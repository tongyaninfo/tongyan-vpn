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
    public async Task BatchCiphertextPreservesOrderAndAccountsOnlyConfirmedPackets()
    {
        foreach (string scenario in new[] { "partial-fatal", "partial-pressure", "prior-control", "budget", "mode-b" })
        {
            byte[] id = RandomNumberGenerator.GetBytes(32), key = RandomNumberGenerator.GetBytes(48);
            var server = OpenSslDtlsPeer.TryCreate(id, key)!;
            using var client = new Client(id, key);
            CryptographicOperations.ZeroMemory(key);
            byte[] wire = new byte[OpenSslDtlsPeer.MaxDatagramSize], plain = new byte[wire.Length];
            Assert.True(Connect(server, client, wire));
            var budget = new SendBufferBudget(scenario == "budget" ? 0 : 8192);
            var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, sendBufferBudget: budget);
            var session = registry.Start(MemoryTunnelTests.User, "local-test", out _)!;
            using var device = new MemoryTunnelTests.MemoryDevice();
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            int nativeCalls = 0;
            List<byte[]> sent = [];
            var channel = new DtlsTrialChannel(socket, server, IPAddress.Loopback, id, session, registry, device,
                long.MaxValue, default, 443, scenario == "mode-b" ? 1 : 2, new(Send, (_, _) => false, SendMany));
            try
            {
                byte[] keepalive = [7];
                Assert.Equal(1, SSL_write(client.Ssl, in keepalive[0], 1));
                int read = BIO_read(client.Wire, ref wire[0], wire.Length);
                Assert.True(channel.ProcessDatagram(wire.AsSpan(0, read), plain, 0));
                // 模拟上一次控制记录已进入 BIO 尚未发送，使本批首次 SSL_write 需要先排空。
                if (scenario == "prior-control") Assert.Equal(DtlsIoResult.Success, server.WritePlaintext([4, 99]));
                ReadOnlyMemory<byte>[] packets = [new byte[] { 1 }, new byte[] { 2, 2 }, new byte[] { 3 }, new byte[] { 4 }];
                var results = new DtlsSendResult[4];
                channel.SendBatch(packets, results);
                var expected = Enumerable.Repeat(DtlsSendResult.Sent, 4).ToArray();
                if (scenario == "partial-fatal") expected[2] = expected[3] = DtlsSendResult.UseTls;
                if (scenario == "partial-pressure") expected[2] = DtlsSendResult.Dropped;
                Assert.Equal(expected, results);
                var delivered = packets.Where((_, i) => expected[i] == DtlsSendResult.Sent).ToArray();
                int firstData = scenario == "prior-control" ? 1 : 0;
                Assert.Equal(firstData + delivered.Length, sent.Count);
                if (firstData != 0)
                {
                    Assert.Equal(sent[0].Length, BIO_write(client.Wire, in sent[0][0], sent[0].Length));
                    Assert.Equal(2, SSL_read(client.Ssl, ref plain[0], plain.Length));
                    Assert.Equal(new byte[] { 4, 99 }, plain[..2]);
                }
                for (int i = 0; i < delivered.Length; i++)
                {
                    var datagram = sent[firstData + i];
                    Assert.Equal(datagram.Length, BIO_write(client.Wire, in datagram[0], datagram.Length));
                    int size = SSL_read(client.Ssl, ref plain[0], plain.Length);
                    Assert.Equal(delivered[i].Length + 1, size);
                    Assert.Equal(0, plain[0]);
                    Assert.True(delivered[i].Span.SequenceEqual(plain.AsSpan(1, size - 1)));
                }
                bool partial = scenario.StartsWith("partial", StringComparison.Ordinal);
                Assert.Equal(partial ? 2 : firstData, nativeCalls);
                Assert.Equal(nativeCalls > 0 ? 8192 : 0, budget.UsedBytes);
                var stats = channel.Snapshot();
                Assert.Equal(delivered.Length, stats.SentPackets);
                Assert.Equal(delivered.Sum(x => x.Length), stats.SentBytes);
                Assert.Equal(scenario == "partial-pressure" ? 1L : 0L, stats.SendPressureDrops);
            }
            finally { await channel.DisposeAsync(); await registry.FinishAsync(session); }
            Assert.Equal(0, budget.UsedBytes);

            int Send(ReadOnlySpan<byte> data, SocketFlags flags, out SocketError error)
            {
                sent.Add(data.ToArray());
                error = SocketError.Success;
                return data.Length;
            }
            int SendMany(ReadOnlySpan<byte> slots, int stride, ReadOnlySpan<int> lengths, out SocketError error)
            {
                if (++nativeCalls == 1)
                {
                    Assert.Equal(4, lengths.Length);
                    int count = scenario == "prior-control" ? 4 : 2;
                    for (int i = 0; i < count; i++) sent.Add(slots.Slice(i * stride, lengths[i]).ToArray());
                    error = SocketError.Success;
                    return count;
                }
                error = scenario == "partial-fatal" ? SocketError.NetworkUnreachable : SocketError.WouldBlock;
                return -1;
            }
        }
    }
}
