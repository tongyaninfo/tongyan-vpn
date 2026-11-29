using System.Threading.Channels;

namespace Tongyan.Vpn.Daemon.Workers;

// 一个已认证的 UDP 会话只有一个 socket 读者和一个顺序处理者。密文槽随这次运行结束而释放。
internal sealed class DtlsDatagramReceiver
{
    internal const int Capacity = 32;
    private long fullDrops;
    private int peakSlots;
    internal long FullDrops => Interlocked.Read(ref fullDrops);
    internal int PeakSlots => Volatile.Read(ref peakSlots);

    internal async Task RunAsync(byte[] scratch,
        Func<Memory<byte>, CancellationToken, ValueTask<int>> receive,
        Func<int> generation, Func<ReadOnlyMemory<byte>, int, bool> consume, CancellationToken cancellation)
    {
        using var life = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        var token = life.Token;
        var slots = new byte[Capacity * scratch.Length];
        var ready = Channel.CreateBounded<(ReadOnlyMemory<byte> Bytes, int Generation)>(
            new BoundedChannelOptions(Capacity) { SingleWriter = true, SingleReader = true });
        long released = 0;
        // 不让同步完成的一串 socket 读取或解密占住对方的启动路径。
        var producer = Task.Run(ReadSocketAsync);
        try
        {
            // 接收任务在所有退出路径都会完成 ready，可复用单读者的等待而无需反复注册取消回调。
            while (!token.IsCancellationRequested && await ready.Reader.WaitToReadAsync())
            {
                while (!token.IsCancellationRequested && ready.Reader.TryRead(out var item))
                {
                    if (!consume(item.Bytes, item.Generation)) return;
                    // 处理者归还之前，生产者不能覆盖该槽，即使它已从通知队列中取出。
                    Interlocked.Increment(ref released);
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            await life.CancelAsync();
            await producer;
        }

        async Task ReadSocketAsync()
        {
            long published = 0;
            try
            {
                while (!token.IsCancellationRequested)
                {
                    int offset = (int)(published % Capacity) * scratch.Length;
                    var slot = slots.AsMemory(offset, scratch.Length);
                    bool wasFull = published - Volatile.Read(ref released) >= Capacity;
                    var destination = wasFull ? scratch.AsMemory() : slot;
                    int epoch = generation();
                    int count = await receive(destination, token);
                    if (count <= 0 || token.IsCancellationRequested) continue;

                    int occupied = (int)(published - Volatile.Read(ref released));
                    if (occupied == Capacity)
                    {
                        Interlocked.Increment(ref fullDrops);
                        continue;
                    }
                    // 等 socket 的过程中槽可能已腾出，仅从暂存缓冲收到的包需要复制。
                    if (wasFull) destination[..count].CopyTo(slot);
                    if (occupied >= peakSlots) Volatile.Write(ref peakSlots, occupied + 1);
                    if (!ready.Writer.TryWrite((slot[..count], epoch)))
                        throw new InvalidOperationException("DTLS receive slot accounting is inconsistent.");
                    published++;
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch
            {
                await life.CancelAsync();
                throw;
            }
            finally { ready.Writer.TryComplete(); }
        }
    }
}
