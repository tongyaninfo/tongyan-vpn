namespace Tongyan.Vpn.Daemon.Service;

internal interface ITunnelDevice : IDisposable
{
    // 单一读循环拥有读缓冲；0 表示等待期间无包，可检查取消。
    int ReadPacket(byte[] buffer);
    // 只借用到同步调用返回；需要保留包内容的实现自行复制有效切片。
    bool TryWrite(ReadOnlySpan<byte> packet);
}
