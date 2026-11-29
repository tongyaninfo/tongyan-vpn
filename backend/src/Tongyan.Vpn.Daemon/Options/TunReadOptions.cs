namespace Tongyan.Vpn.Daemon.Options;

internal static class TunReadOptions
{
    internal const string EnvironmentVariable = "TONGYAN_VPN_TUN_READ_BATCH";

    // 未显式启用时逐包 poll，便于同一版本在相同连接条件下对照。
    internal static int Parse(string? value) => value switch
    {
        null or "1" => 1,
        "16" => 16,
        "32" => 32,
        _ => throw new InvalidTunReadConfigurationException()
    };
}

internal sealed class InvalidTunReadConfigurationException() :
    Exception($"{TunReadOptions.EnvironmentVariable} must be 1, 16 or 32.");
