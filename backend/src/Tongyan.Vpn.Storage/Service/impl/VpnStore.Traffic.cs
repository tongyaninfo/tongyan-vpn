using System.Numerics;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private static readonly int[] TrafficChartSteps = [10, 20, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400];
    private static bool IsTrafficBoundary(DateTimeOffset time) => time.UtcTicks % (10 * TimeSpan.TicksPerSecond) == 0;

    public void WriteTrafficBucket(TrafficBucketWrite bucket)
    {
        if (!IsTrafficBoundary(bucket.BucketStartUtc) || bucket.CoverageMask is < 1 or > 1023 ||
            string.IsNullOrWhiteSpace(bucket.BatchId) || bucket.BatchId.Length > 128 ||
            bucket.RxBytes < 0 || bucket.TxBytes < 0)
            throw new ArgumentException("流量采集片段无效。", nameof(bucket));

        long start = bucket.BucketStartUtc.ToUnixTimeSeconds();
        const string insert = """
            INSERT INTO traffic_10s(user_id,bucket_utc,batch_id,inbound_bytes,outbound_bytes,coverage)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5)
            """;
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        // 全站行是整批的幂等凭据。事务中同时提交对应用户行，避免重试重复计数或只写入一方。
        if (Run(db, tx, insert + " ON CONFLICT(user_id,bucket_utc,batch_id) DO NOTHING",
            0, start, bucket.BatchId, bucket.RxBytes, bucket.TxBytes, bucket.CoverageMask) == 0) return;

        using var command = Cmd(db, tx, insert, 0L, start, bucket.BatchId, 0L, 0L, bucket.CoverageMask);
        command.Prepare();
        long rx = 0, txBytes = 0;
        foreach (var (userId, bytes) in bucket.Users)
        {
            long id = Id(userId);
            if (bytes.RxBytes < 0 || bytes.TxBytes < 0) throw new ArgumentException("用户流量不能为负数。", nameof(bucket));
            if (bytes.RxBytes == 0 && bytes.TxBytes == 0) continue;
            rx = checked(rx + bytes.RxBytes);
            txBytes = checked(txBytes + bytes.TxBytes);
            command.Parameters[0].Value = id;
            command.Parameters[3].Value = bytes.RxBytes;
            command.Parameters[4].Value = bytes.TxBytes;
            command.ExecuteNonQuery();
        }
        if (rx != bucket.RxBytes || txBytes != bucket.TxBytes)
            throw new ArgumentException("用户汇总与服务端总量不一致。", nameof(bucket));
        tx.Commit();
    }

    public TrafficHistory QueryTraffic(DateTimeOffset from, DateTimeOffset to, string? userId)
    {
        if (!IsTrafficBoundary(from) || !IsTrafficBoundary(to) || to <= from || to - from > TimeSpan.FromDays(90))
            throw StoreFault.Invalid("查询时段须按 10 秒对齐，最长 90 天。");
        var scope = userId == null ? 0L : Id(userId);
        var start = from.ToUnixTimeSeconds();
        var end = to.ToUnixTimeSeconds();
        // 最多 600 个图点，较长区间采用整分钟或整小时，便于对照时间轴。
        int step = TrafficChartSteps.First(seconds => end - start <= 600L * seconds);

        // 用户仅写非零流量。用全站片段表达采集覆盖，区分该用户实测为零和整段没有采集数据。
        var source = scope == 0 ? "g" : "u";
        var join = scope == 0 ? "" : """
            LEFT JOIN traffic_10s u ON u.user_id=$p3 AND u.bucket_utc=g.bucket_utc AND u.batch_id=g.batch_id
            """;
        using var db = Open();
        db.CreateAggregate<int, int, int>("covered_seconds", 0, static (mask, part) => mask | part,
            static mask => BitOperations.PopCount((uint)mask), isDeterministic: true);
        var sql = $"""
            WITH buckets AS (
                SELECT g.bucket_utc AS at, SUM({source}.inbound_bytes) AS rx, SUM({source}.outbound_bytes) AS tx,
                       covered_seconds(g.coverage) AS covered
                FROM traffic_10s g {join}
                WHERE g.user_id=0 AND g.bucket_utc >= $p0 AND g.bucket_utc < $p1 GROUP BY g.bucket_utc
            )
            SELECT (at-$p0)/$p2 AS point, COALESCE(SUM(rx),0), COALESCE(SUM(tx),0), SUM(covered)
            FROM buckets GROUP BY point ORDER BY point
            """;
        using var query = Cmd(db, null, sql, scope == 0 ? [start, end, step] : [start, end, step, scope]);
        using var reader = query.ExecuteReader();
        int count = (int)((end - start + step - 1) / step);
        var points = new TrafficHistoryPoint[count];
        for (var i = 0; i < count; i++)
            points[i] = new(DateTimeOffset.FromUnixTimeSeconds(start + (long)i * step), 0, 0, 0);
        long rxTotal = 0, txTotal = 0;
        while (reader.Read())
        {
            int index = reader.GetInt32(0);
            long rx = reader.GetInt64(1), txBytes = reader.GetInt64(2);
            points[index] = new(points[index].At, rx, txBytes, reader.GetInt32(3));
            rxTotal = checked(rxTotal + rx);
            txTotal = checked(txTotal + txBytes);
        }
        return new(from.ToUniversalTime(), to.ToUniversalTime(), step, rxTotal, txTotal, points);
    }
}
