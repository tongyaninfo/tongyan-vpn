using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Tongyan.Vpn.Daemon.Workers;

// Linux 64 位 sendmmsg ABI，每个 iovec 独占一条完整 DTLS 数据报，连接的 UDP socket 提供目的地址。
internal static class LinuxDtlsBatchSocket
{
    internal static DtlsWireSender.SendManyCall? Create(Socket socket)
    {
        if (!OperatingSystem.IsLinux() ||
            RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64)) return null;
        return (ReadOnlySpan<byte> slots, int stride, ReadOnlySpan<int> sizes, out SocketError error) =>
            Submit(socket.SafeHandle, slots, stride, sizes, out error);
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct Vector { internal byte* Data; internal nuint Size; }

    [StructLayout(LayoutKind.Explicit, Size = 64)]
    private unsafe struct Message
    {
        [FieldOffset(16)] internal Vector* Vectors;
        [FieldOffset(24)] internal nuint VectorCount;
    }

    [DllImport("libc", EntryPoint = "sendmmsg", SetLastError = true)]
    private static extern unsafe int SendMany(SafeSocketHandle socket, Message* messages, uint count, int flags);

    private static unsafe int Submit(SafeSocketHandle socket, ReadOnlySpan<byte> slots, int stride,
        ReadOnlySpan<int> sizes, out SocketError error)
    {
        ValidateSlots(slots, stride, sizes);
        // 清空全部 msghdr，包括地址、控制消息和所有填充位。
        Vector* vectors = stackalloc Vector[4];
        Message* messages = stackalloc Message[4];
        new Span<Message>(messages, 4).Clear();
        fixed (byte* first = slots)
        {
            for (int i = 0; i < sizes.Length; i++)
            {
                vectors[i] = new() { Data = first + i * stride, Size = (nuint)sizes[i] };
                messages[i].Vectors = vectors + i;
                messages[i].VectorCount = 1;
            }
            try
            {
                const int dontWait = 0x40, noSignal = 0x4000;
                int sent = SendMany(socket, messages, (uint)sizes.Length, dontWait | noSignal);
                if (sent >= 0) { error = SocketError.Success; return sent; }
                error = Marshal.GetLastPInvokeError() switch
                {
                    4 => SocketError.Interrupted, 11 => SocketError.WouldBlock,
                    105 => SocketError.NoBufferSpaceAvailable, 90 => SocketError.MessageSize,
                    38 or 95 => SocketError.OperationNotSupported, 101 => SocketError.NetworkUnreachable,
                    111 => SocketError.ConnectionRefused, 113 => SocketError.HostUnreachable,
                    9 or 88 => SocketError.NotSocket, 13 => SocketError.AccessDenied, 22 => SocketError.InvalidArgument,
                    107 => SocketError.NotConnected, 32 => SocketError.Shutdown, _ => SocketError.SocketError
                };
                return -1;
            }
            catch (EntryPointNotFoundException) { error = SocketError.OperationNotSupported; return -1; }
        }
    }

    internal static void ValidateSlots(ReadOnlySpan<byte> slots, int stride, ReadOnlySpan<int> sizes)
    {
        if (sizes.Length is < 1 or > 4 || stride <= 0)
            throw new ArgumentOutOfRangeException(nameof(sizes));
        for (int i = 0; i < sizes.Length; i++)
            if (sizes[i] <= 0 || sizes[i] > stride || (long)i * stride + sizes[i] > slots.Length)
                throw new ArgumentOutOfRangeException(nameof(sizes));
    }
}
