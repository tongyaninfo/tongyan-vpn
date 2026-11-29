using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal interface IManagedRouteJournal
{
    HashSet<string> Load();
    void Save(HashSet<string> routes);
}

// 该文件只记录本项目拥有或正准备创建的路由。表与进程均消失后仍可回收本次开机、同网络命名空间内的残留。
internal sealed class ManagedRouteJournal(string directory, string tun) : IManagedRouteJournal
{
    private sealed record Receipt(int Version, string Boot, string Namespace, string Tun, string[] Routes);

    private (string Path, string Boot, string Namespace) Identity()
    {
        if (!OperatingSystem.IsLinux() || !LinuxManagedNetwork.IsValidInterface(tun) || !Directory.Exists(directory) ||
            (File.GetUnixFileMode(directory) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0) throw Invalid();
        string boot = File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim();
        string? netns = new FileInfo("/proc/self/ns/net").LinkTarget;
        if (!Guid.TryParseExact(boot, "D", out _) || netns == null ||
            !netns.StartsWith("net:[", StringComparison.Ordinal) || !netns.EndsWith(']') ||
            !ulong.TryParse(netns.AsSpan(5, netns.Length - 6), out ulong inode) || inode == 0) throw Invalid();
        return (Path.Combine(directory, $"managed-network-{tun}-{inode}.json"), boot, netns);
    }

    public HashSet<string> Load()
    {
        if (!OperatingSystem.IsLinux()) throw Invalid();
        try
        {
            var state = Identity();
            var file = new FileInfo(state.Path);
            if (file.LinkTarget != null) throw Invalid();
            Receipt? record;
            try
            {
                using var stream = new FileStream(state.Path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (stream.Length > 64L * 1024 * 1024 ||
                    (File.GetUnixFileMode(state.Path) & ~(UnixFileMode.UserRead | UnixFileMode.UserWrite)) != 0) throw Invalid();
                record = JsonSerializer.Deserialize<Receipt>(stream);
            }
            catch (FileNotFoundException) { return []; }
            if (record is not { Version: 1 } || record.Tun != tun || record.Namespace != state.Namespace ||
                !Guid.TryParseExact(record.Boot, "D", out _) || record.Routes == null ||
                record.Routes.Any(p => !LinuxManagedNetwork.Cidr(p, false))) throw Invalid();
            // 重启后内核路由生命周期已经结束，不凭上次启动的记录认领当前同标记路由。
            return record.Boot == state.Boot ? record.Routes.ToHashSet(StringComparer.Ordinal) : [];
        }
        catch (Exception e) when (IoFailure(e)) { throw Invalid(); }
    }

    public void Save(HashSet<string> routes)
    {
        if (!OperatingSystem.IsLinux()) throw Invalid();
        try
        {
            var state = Identity();
            string next = state.Path + ".next";
            if (new FileInfo(next).LinkTarget != null || new FileInfo(state.Path).LinkTarget != null) throw Invalid();
            if (File.Exists(next) && (File.GetUnixFileMode(next) & ~(UnixFileMode.UserRead | UnixFileMode.UserWrite)) != 0)
                throw Invalid();
            var options = new FileStreamOptions { Access = FileAccess.Write, Mode = FileMode.Create,
                Share = FileShare.None, Options = FileOptions.WriteThrough, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite };
            using (var stream = new FileStream(next, options))
            {
                JsonSerializer.Serialize(stream, new Receipt(1, state.Boot, state.Namespace, tun, routes.Order(StringComparer.Ordinal).ToArray()));
                stream.Flush(flushToDisk: true);
            }
            File.Move(next, state.Path, overwrite: true);
            // rename 对读者是原子的；目录项也必须落盘才能在创建路由之前确认为可靠记录。
            int fd = OpenDirectory(directory, 0);
            if (fd < 0) throw Invalid();
            try { if (SyncDirectory(fd) != 0) throw Invalid(); }
            finally { _ = CloseDirectory(fd); }
        }
        catch (Exception e) when (IoFailure(e)) { throw Invalid(); }
    }

    private static bool IoFailure(Exception e) => e is IOException or UnauthorizedAccessException or JsonException or Win32Exception or PlatformNotSupportedException;
    private static ManagedNetworkException Invalid() => new("network-ownership-invalid");

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi)] private static extern int OpenDirectory(string path, int flags);
    [DllImport("libc", EntryPoint = "fsync")] private static extern int SyncDirectory(int fd);
    [DllImport("libc", EntryPoint = "close")] private static extern int CloseDirectory(int fd);
}
