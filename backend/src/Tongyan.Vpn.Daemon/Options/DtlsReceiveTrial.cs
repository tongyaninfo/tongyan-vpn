using System.Net.Sockets;

namespace Tongyan.Vpn.Daemon.Options;

internal enum DtlsReceiveMode { Default, SocketBuffer, BufferedReader }

internal sealed record DtlsReceiveSetting(DtlsReceiveMode Mode, int RequestedBufferBytes, int EffectiveBufferBytes);

// 同一会话只有维护任务写档位。单个不可变快照让 IPC 和收包者看到同一组已生效的参数。
internal sealed class DtlsReceiveTrial
{
    internal const string FilePath = ControlledTrialFile.DirectoryPath + "/dtls-receive-mode";
    internal const string HotPathFilePath = ControlledTrialFile.DirectoryPath + "/dtls-hotpath-mode";
    internal const int BufferRequestBytes = 229_376;
    private readonly Socket socket;
    private volatile DtlsReceiveSetting setting;

    internal DtlsReceiveTrial(Socket socket)
    {
        this.socket = socket;
        int effective;
        try { effective = socket.ReceiveBufferSize; }
        catch (SocketException) { effective = 0; }
        setting = new(DtlsReceiveMode.Default, 0, effective);
    }

    internal DtlsReceiveSetting Snapshot() => setting;

    internal bool TryPromote(DtlsReceiveMode requested)
    {
        var current = setting;
        if (requested <= current.Mode) return true;
        try
        {
            // 1 → 2 只改变用户态读取方式，保留已核实的 socket 配置。
            int effective = current.EffectiveBufferBytes;
            if (current.Mode == DtlsReceiveMode.Default)
            {
                socket.ReceiveBufferSize = BufferRequestBytes;
                effective = socket.ReceiveBufferSize;
            }
            setting = new(requested, BufferRequestBytes, effective);
            return true;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            return false;
        }
    }

    internal static DtlsReceiveMode ReadMode() => (DtlsReceiveMode)ControlledTrialFile.Read(FilePath, ReadMode, 0);

    // 独立的可逆开关用于同一条已认证会话的双向对照。缺失、内容非法或权限不对均走基线。
    internal static int ReadHotPath() => ControlledTrialFile.Read(HotPathFilePath, ReadMode, 0);

    internal static int ReadMode(Stream stream)
    {
        Span<byte> bytes = stackalloc byte[4];
        var value = bytes[..stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false)];
        if (value.EndsWith("\r\n"u8)) value = value[..^2];
        else if (value.EndsWith("\n"u8)) value = value[..^1];
        if (value.SequenceEqual("1"u8)) return 1;
        return value.SequenceEqual("2"u8) ? 2 : 0;
    }
}
