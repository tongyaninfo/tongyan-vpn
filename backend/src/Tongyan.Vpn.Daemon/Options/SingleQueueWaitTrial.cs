namespace Tongyan.Vpn.Daemon.Options;

// 可选的现场对照开关。同一会话可交替两档；路径固定在受管理员控制的 /run 下，数据包路径只访问内存。
internal sealed class SingleQueueWaitTrial(Action<bool> apply)
{
    internal const string FilePath = "/run/tongyan-vpn-perf/single-queue-wait-us";
    internal const string EnvironmentVariable = "TONGYAN_VPN_SINGLE_QUEUE_WAIT_LIVE";
    private Setting? previous;
    internal enum Setting { Off, On, Unavailable }

    internal void Refresh()
    {
        Setting setting;
        try
        {
            using var file = File.OpenRead(FilePath);
            setting = ReadSetting(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            setting = Setting.Unavailable;
        }
        if (setting == previous) return;
        apply(setting == Setting.On);
        previous = setting;
        // 仅在状态变化时记录固定枚举，不输出文件原文。
        Console.WriteLine($"Single queue wait trial: {setting}.");
    }

    internal static Setting ReadSetting(Stream file)
    {
        Span<byte> bytes = stackalloc byte[7];
        var value = bytes[..file.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false)];
        if (value.Length == bytes.Length) return Setting.Unavailable;
        if (value.EndsWith("\r\n"u8)) value = value[..^2];
        else if (value.EndsWith("\n"u8)) value = value[..^1];
        if (value.SequenceEqual("1000"u8)) return Setting.On;
        return value.SequenceEqual("0"u8) ? Setting.Off : Setting.Unavailable;
    }
}
