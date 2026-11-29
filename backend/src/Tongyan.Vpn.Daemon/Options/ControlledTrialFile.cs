using System.Runtime.InteropServices;

namespace Tongyan.Vpn.Daemon.Options;

// 现场档位仅读取 /run 下由管理员控制的目录和普通文件，文件缺失或不可信时恢复基线。
internal static class ControlledTrialFile
{
    internal const string DirectoryPath = "/run/tongyan-vpn-perf";

    // 显式写 0 时仍需留基线采样；文件缺失或内容非法则结束采样并恢复原值。
    internal static bool? ReadSwitch(Stream stream)
    {
        Span<byte> bytes = stackalloc byte[4];
        var value = bytes[..stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false)];
        if (value.EndsWith("\r\n"u8)) value = value[..^2];
        else if (value.EndsWith("\n"u8)) value = value[..^1];
        if (value.SequenceEqual("1"u8)) return true;
        return value.SequenceEqual("0"u8) ? false : null;
    }

    internal static T Read<T>(string path, Func<Stream, T> parse, T fallback)
    {
        try
        {
            if (!OperatingSystem.IsLinux() || !IsControlled(DirectoryPath, DirectoryType) ||
                !IsControlled(path, RegularFileType)) return fallback;
            using var file = File.OpenRead(path);
            return parse(file);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or EntryPointNotFoundException)
        {
            return fallback;
        }
    }

    // 固定目录在 /run 下；先确认它只归 root 写，再检查文件且不跟随符号链接，避免打开设备或 FIFO。
    private const int DirectoryType = 0x4000, RegularFileType = 0x8000;
    private const uint TypeModeOwner = 0x0b; // STATX_TYPE | STATX_MODE | STATX_UID
    private static bool IsControlled(string path, int expectedType) =>
        Statx(-100, path, 0x100, TypeModeOwner, out var stat) == 0 &&
        (stat.Mask & TypeModeOwner) == TypeModeOwner && stat.Owner == 0 &&
        (stat.Mode & 0xf000) == expectedType &&
        (stat.Mode & (int)(UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0;

    // Linux statx UAPI 在 x86-64 和 arm64 上共用这三个偏移与 256 字节的输出缓冲。
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct FileStatus
    {
        [FieldOffset(0)] internal uint Mask;
        [FieldOffset(20)] internal uint Owner;
        [FieldOffset(28)] internal ushort Mode;
    }

    [DllImport("libc", EntryPoint = "statx")]
    private static extern int Statx(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags,
        uint mask, out FileStatus status);
}
