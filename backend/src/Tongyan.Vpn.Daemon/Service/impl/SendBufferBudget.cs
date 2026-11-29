using System.Buffers;
using System.Numerics;
using System.Security.Cryptography;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 只在底层池租约改变时计费，当前在队列、写者及会话空闲缓存内的数组都占用额度。
internal sealed class SendBufferBudget(long limitBytes)
{
    internal static readonly SendBufferBudget ProcessWide = new(64L * 1024 * 1024);
    private long usedBytes;
    internal long LimitBytes => limitBytes;
    internal long UsedBytes => Interlocked.Read(ref usedBytes);

    internal bool TryRent(ArrayPool<byte> pool, int minimumLength, out byte[] buffer)
    {
        buffer = null!;
        // 标准池使用 2 的幂次桶，先检查典型实际大小，避免额度已满时反复租还。
        // 自定义池仍可返回更大的数组；取得实际容量后必须校正，成功后才交给会话。
        int reserved = ReferenceEquals(pool, ArrayPool<byte>.Shared)
            ? (int)BitOperations.RoundUpToPowerOf2((uint)Math.Max(minimumLength, 16)) : minimumLength;
        if (!TryReserve(reserved)) return false;
        byte[] rented;
        try { rented = pool.Rent(minimumLength); }
        catch { Interlocked.Add(ref usedBytes, -reserved); throw; }
        int adjustment = rented.Length - reserved;
        if (adjustment > 0 && !TryReserve(adjustment))
        {
            try { ClearAndReturn(pool, rented, minimumLength); }
            finally { Interlocked.Add(ref usedBytes, -reserved); }
            return false;
        }
        if (adjustment < 0) Interlocked.Add(ref usedBytes, adjustment);
        buffer = rented;
        return true;
    }

    private bool TryReserve(int bytes)
    {
        long used = UsedBytes;
        while (bytes <= limitBytes - used)
        {
            long observed = Interlocked.CompareExchange(ref usedBytes, used + bytes, used);
            if (observed == used) return true;
            used = observed;
        }
        return false;
    }

    internal void Return(ArrayPool<byte> pool, byte[] buffer, int usableLength)
    {
        try { ClearAndReturn(pool, buffer, usableLength); }
        finally { Interlocked.Add(ref usedBytes, -buffer.Length); }
    }

    private static void ClearAndReturn(ArrayPool<byte> pool, byte[] bytes, int usableLength)
    {
        CryptographicOperations.ZeroMemory(bytes.AsSpan(0, usableLength));
        pool.Return(bytes);
    }
}
