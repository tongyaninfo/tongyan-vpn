using System.Security.Cryptography;
using Tongyan.Vpn.Protocol;

namespace Tongyan.Vpn.Daemon.Models;

internal enum OutboundQueueResult { Accepted, Full, Closed, TooLarge, BudgetExceeded, WaitingForSlot }

// 生产者、队列、单一 TLS 写者依次移交同一数组的所有权。结构体本身不产生逐包对象。
internal readonly struct OutboundFrame(byte[] buffer, CstpFrameType type, int payloadLength, long sampledAt = -1)
{
    internal byte[] Buffer { get; } = buffer;
    internal CstpFrameType Type { get; } = type;
    // 只描述此帧出队时已有的后续帧，用于写者决定是否开始 TLS 合批。
    internal bool HadQueuedSuccessor { get; init; }
    internal int PayloadLength { get; } = payloadLength;
    // 只有抽中的 DATA 帧携带单调时钟时间戳，-1 表示跳过本帧的驻留时间测量。
    internal long SampledAt { get; } = sampledAt;
    internal ReadOnlyMemory<byte> Bytes => Buffer.AsMemory(0, CstpCodec.HeaderSize + PayloadLength);
    internal void Clear() => CryptographicOperations.ZeroMemory(Buffer.AsSpan(0, CstpCodec.HeaderSize + PayloadLength));
}
