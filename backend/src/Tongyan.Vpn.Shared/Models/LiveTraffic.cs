namespace Tongyan.Vpn.Shared.Models;

// At 是已结束的 UTC 一秒窗口的起点；Rx 为 VPN 服务端收到的内层字节，Tx 为发给客户端的内层字节。
public sealed record LiveTrafficPoint(DateTimeOffset At, long RxBytes, long TxBytes);
public sealed record LiveTraffic(DateTimeOffset? Latest, LiveTrafficPoint[] Server, Dictionary<string, LiveTrafficPoint[]> Users)
{
    public TrafficPersistenceStatus? Persistence { get; init; }
}
public sealed record TrafficPersistenceStatus(int PendingBatches, long WriteFailures, long DroppedBatches, DateTimeOffset? LastSuccessUtc);
