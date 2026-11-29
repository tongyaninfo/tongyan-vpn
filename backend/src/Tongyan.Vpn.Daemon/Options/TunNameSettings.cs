using Tongyan.Vpn.Shared.Common;

namespace Tongyan.Vpn.Daemon.Options;

internal static class TunNameSettings
{
    internal const string DefaultName = "tongyanvpn0";
    internal const string RenameSocket = "/run/tongyan-vpn-tun-rename.sock";
    private const string SavedName = "/var/lib/tongyan-vpn-tun/name";
    private const string OwnerAlias = "tongyan-vpn:tun:v1";

    internal static string StartName() =>
        Environment.GetEnvironmentVariable("TONGYAN_VPN_TUN") ?? ReadSavedName() ?? DefaultName;

    internal static string? ReadSavedName()
    {
        // 只读取 root 辅助服务维护的固定文件。格式和长度都可在启动时核对。
        try
        {
            using var stream = File.OpenRead(SavedName);
            Span<byte> bytes = stackalloc byte[17];
            int count = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            if (count is < 2 or > 16 || bytes[count - 1] != (byte)'\n')
                throw new IOException("Invalid persisted TUN name.");
            string name = System.Text.Encoding.ASCII.GetString(bytes[..(count - 1)]);
            return TunNameValidation.IsExistingName(name) ? name : throw new IOException("Invalid persisted TUN name.");
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }

    internal static bool CanRename(string name) =>
        Environment.GetEnvironmentVariable("TONGYAN_VPN_TUN") == null &&
        (Environment.GetEnvironmentVariable("TONGYAN_VPN_TUN_PROVISION") ?? "auto") == "auto" &&
        File.Exists(RenameSocket) && HasOwnerAlias(name);

    private static bool HasOwnerAlias(string name)
    {
        if (!TunNameValidation.IsExistingName(name)) return false;
        try { return File.ReadAllText($"/sys/class/net/{name}/ifalias").Trim() == OwnerAlias; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }
}
