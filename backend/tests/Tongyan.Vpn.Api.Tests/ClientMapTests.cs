using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class ClientMapTests
{
    [Fact]
    public async Task ConcurrentReadersShareCompleteSamplesAndRatesUseEachSession()
    {
        var clock = new Clock();
        var instance = Guid.NewGuid();
        var requests = new List<string?>();
        var rows = Enumerable.Range(1, 103).Select(Row).ToArray();
        using var worker = new ClientMapWorker((request, _) =>
        {
            requests.Add(request.SessionId);
            return Task.FromResult(Reply(request, instance, 1, rows));
        }, clock);

        var firstReader = worker.ReadAsync(default);
        var secondReader = worker.ReadAsync(default);
        await worker.RefreshAsync(default);
        var cold = await firstReader;
        Assert.Same(cold, await secondReader);
        Assert.Equal(new string?[] { null, "100" }, requests);
        Assert.Equal(103, cold.Items.Length);
        Assert.All(cold.Items, item =>
        {
            Assert.Equal("shared-user", item.Name);
            Assert.Equal("198.51.100.17", item.SourceIp);
            Assert.Null(item.UploadBitsPerSecond);
            Assert.Null(item.DownloadBitsPerSecond);
        });

        clock.Elapsed += TimeSpan.FromMilliseconds(1250);
        rows[0] = rows[0] with { BytesReceived = 250, BytesSent = 1_000 };
        rows[101] = rows[101] with { BytesReceived = 2_000, BytesSent = 500 };
        await worker.RefreshAsync(default);
        var updated = await worker.ReadAsync(default);
        Assert.Equal(clock.GetUtcNow(), updated.SampledAt);
        Assert.Equal((1600d, 6400d), (updated.Items[0].UploadBitsPerSecond, updated.Items[0].DownloadBitsPerSecond));
        Assert.Equal((12_800d, 3200d), (updated.Items[101].UploadBitsPerSecond, updated.Items[101].DownloadBitsPerSecond));
        Assert.Equal((0d, 0d), (updated.Items[102].UploadBitsPerSecond, updated.Items[102].DownloadBitsPerSecond));
        Assert.Equal(4, requests.Count);
        Assert.Same(updated, await worker.ReadAsync(default));
        Assert.Equal(4, requests.Count);
    }

    [Fact]
    public async Task MembershipChangesRetryWholeSnapshotAndFailedSampleDiscardsRateBaseline()
    {
        var clock = new Clock();
        var instance = Guid.NewGuid();
        var rows = Enumerable.Range(1, 101).Select(Row).ToArray();
        long generation = 1;
        int disruptedSweeps = 1;
        using var worker = new ClientMapWorker((request, _) =>
        {
            if (request.SessionId != null && disruptedSweeps-- > 0)
            {
                // 保持在线总数不变，但在分页期间首条已经下线且有新连接加入。
                rows = [.. rows.Skip(1), Row(102 + (int)generation)];
                generation++;
            }
            return Task.FromResult(Reply(request, instance, generation, rows));
        }, clock);

        var pending = worker.ReadAsync(default);
        await worker.RefreshAsync(default);
        var replaced = await pending;
        Assert.Equal(101, replaced.Items.Length);
        Assert.DoesNotContain(replaced.Items, item => item.Id == "1");
        Assert.Contains(replaced.Items, item => item.Id == "103");

        clock.Elapsed += TimeSpan.FromSeconds(1);
        disruptedSweeps = 2;
        await worker.RefreshAsync(default);
        var fault = await Assert.ThrowsAsync<StoreFault>(() => worker.ReadAsync(default));
        Assert.Equal(503, fault.Status);

        clock.Elapsed += TimeSpan.FromSeconds(1);
        await worker.RefreshAsync(default);
        var recovered = await worker.ReadAsync(default);
        Assert.Equal(101, recovered.Items.Length);
        Assert.All(recovered.Items, item => Assert.Null(item.UploadBitsPerSecond));

        clock.Elapsed += TimeSpan.FromSeconds(1);
        rows = [];
        generation++;
        await worker.RefreshAsync(default);
        Assert.Empty((await worker.ReadAsync(default)).Items);
    }

    private static TunnelMapCounter Row(int number) => new(number.ToString(), "187", "shared-user", "group",
        "10.0.0.2", "198.51.100.17", DateTimeOffset.UnixEpoch, 0, 0);

    private static TunnelIpcResponse Reply(TunnelIpcRequest request, Guid instance, long generation, TunnelMapCounter[] rows)
    {
        int index = request.SessionId == null ? 0 : Array.FindIndex(rows, row => row.Id == request.SessionId) + 1;
        return new(request.RequestId, true, "OK", MapPage: new(instance, generation, rows.Length,
            rows.Skip(index).Take(request.PageSize!.Value).ToArray()));
    }

    private sealed class Clock : TimeProvider
    {
        internal TimeSpan Elapsed { get; set; }
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Elapsed.Ticks;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch + Elapsed;
    }
}
