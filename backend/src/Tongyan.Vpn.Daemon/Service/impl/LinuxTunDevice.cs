using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Tongyan.Vpn.Shared.Common;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class LinuxTunDevice : ITunnelDevice
{
    // linux-x64 / arm64 的 ifreq 大小为 40，设备应由部署者预先创建并配置地址。
    private const uint TunSetIff = 0x400454ca, TunGetIff = 0x800454d2;
    private readonly SafeFileHandle handle;
    private int renaming;
    internal uint InterfaceIndex { get; }

    private LinuxTunDevice(SafeFileHandle handle, uint index)
    {
        this.handle = handle;
        InterfaceIndex = index;
    }

    internal static LinuxTunDevice Open(string name)
    {
        if (!OperatingSystem.IsLinux() ||
            RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.Arm64))
            throw new PlatformNotSupportedException("Linux x64/arm64 required.");
        if (!TunNameValidation.IsExistingName(name))
            throw new ArgumentException("Invalid TUN interface name.");
        uint originalIndex = LookupIndex(name);
        if (!File.Exists($"/sys/class/net/{name}/tun_flags") || originalIndex == 0)
            throw new IOException("Configured TUN is missing.");

        // 非阻塞读写使关闭延迟有上界；不调用宿主命令，不配置路由与内核参数。
        const int readWriteNonBlockCloseOnExec = 2 | 0x800 | 0x80000;
        int fd = open("/dev/net/tun", readWriteNonBlockCloseOnExec);
        if (fd < 0) throw NativeFailure("TUN open");
        var handle = new SafeFileHandle((IntPtr)fd, true);
        try
        {
            byte[] ifreq = new byte[40];
            Encoding.ASCII.GetBytes(name).CopyTo(ifreq, 0);
            BitConverter.GetBytes((ushort)0x1001).CopyTo(ifreq, 16); // IFF_TUN | IFF_NO_PI
            if (ioctl(handle, TunSetIff, ifreq) != 0) throw NativeFailure("TUN attach");
            if (LookupIndex(name) != originalIndex) throw new IOException("Configured TUN changed during attach.");
            return new LinuxTunDevice(handle, originalIndex);
        }
        catch { handle.Dispose(); throw; }
    }

    internal static uint LookupIndex(string name) => if_nametoindex(name);

    internal string? AttachedName()
    {
        // 从现有文件描述符读回名字，避免将另一个同名接口当作已应用。
        byte[] ifreq = new byte[40];
        if (ioctl(handle, TunGetIff, ifreq) != 0) return null;
        int length = ifreq.AsSpan(0, 16).IndexOf((byte)0);
        if (length <= 0) return null;
        string name = Encoding.ASCII.GetString(ifreq, 0, length);
        return LookupIndex(name) == InterfaceIndex ? name : null;
    }

    internal void SetRenaming(bool value) => Volatile.Write(ref renaming, value ? 1 : 0);

    public int ReadPacket(byte[] buffer) => ReadPacket(buffer, waitForPacket: true);

    internal int ReadPacket(byte[] buffer, bool waitForPacket)
    {
        if (waitForPacket)
        {
            var descriptor = new PollFd { Fd = handle.DangerousGetHandle().ToInt32(), Events = 1 };
            int state = poll(ref descriptor, 1, 250);
            if (state == 0 || (state < 0 && Marshal.GetLastPInvokeError() == 4)) return 0;
            if (state < 0) throw NativeFailure("TUN poll");
            if ((descriptor.Returned & (8 | 16 | 32)) != 0)
                throw new IOException($"TUN poll returned device error flags ({descriptor.Returned}).");
        }
        // TUN 以 O_NONBLOCK 打开，每次 read 仍只返回一个完整 IP 包。空读或中断结束本批。
        nint count = read(handle, buffer, (nuint)buffer.Length);
        if (count < 0 && Marshal.GetLastPInvokeError() is 4 or 11) return 0;
        if (count < 0) throw NativeFailure("TUN read");
        if (count == 0) throw new IOException("TUN read reached end of device.");
        return (int)count;
    }

    public bool TryWrite(ReadOnlySpan<byte> packet)
    {
        nint count = write(handle, in MemoryMarshal.GetReference(packet), (nuint)packet.Length);
        if (count < 0)
        {
            int error = Marshal.GetLastPInvokeError();
            // 老内核短暂关闭链路时会返回 EIO。此期间只丢该包，已建会话可继续使用同一个 TUN。
            if (error is 4 or 11 || error == 5 && Volatile.Read(ref renaming) != 0) return false;
        }
        if (count != packet.Length) throw NativeFailure("TUN write");
        return true;
    }

    public void Dispose() => handle.Dispose();
    private static IOException NativeFailure(string action) =>
        new($"{action} failed (errno {Marshal.GetLastPInvokeError()}).");

    [StructLayout(LayoutKind.Sequential)]
    private struct PollFd { public int Fd; public short Events; public short Returned; }

    [DllImport("libc", SetLastError = true)] private static extern int open(string path, int flags);
    [DllImport("libc", SetLastError = true)] private static extern uint if_nametoindex(string name);
    [DllImport("libc", SetLastError = true)] private static extern int ioctl(SafeFileHandle fd, nuint request, [In, Out] byte[] arg);
    [DllImport("libc", SetLastError = true)] private static extern int poll(ref PollFd fds, nuint count, int timeout);
    [DllImport("libc", SetLastError = true)] private static extern nint read(SafeFileHandle fd, [Out] byte[] buffer, nuint count);
    [DllImport("libc", SetLastError = true)] private static extern nint write(SafeFileHandle fd, in byte buffer, nuint count);
}
