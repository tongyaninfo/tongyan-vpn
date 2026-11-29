using System.Globalization;

namespace Tongyan.Vpn.Shared.Models;

// RX 指服务端接收、TX 指服务端发出。统计内层 IP 包字节数，查询区间采用 [From, To)。
public sealed record TrafficHistory(DateTimeOffset From, DateTimeOffset To, int StepSeconds, long RxBytes, long TxBytes,
    TrafficHistoryPoint[] Points)
{
    // 长区间累计可能超出 JavaScript 安全整数范围，额外提供可精确相加的十进制字节总数。
    public string RxBytesExact => RxBytes.ToString(CultureInfo.InvariantCulture);
    public string TxBytesExact => TxBytes.ToString(CultureInfo.InvariantCulture);
}
public sealed record TrafficHistoryPoint(DateTimeOffset At, long RxBytes, long TxBytes, int CoveredSeconds);
public sealed record TrafficByteCount(long RxBytes, long TxBytes);

// 一个已封存的采集片段。CoverageMask 的低十位按时间从早到晚标记已采到的秒，重试必须沿用 BatchId。
public sealed record TrafficBucketWrite(string BatchId, DateTimeOffset BucketStartUtc, int CoverageMask, long RxBytes,
    long TxBytes, IReadOnlyDictionary<string, TrafficByteCount> Users);
