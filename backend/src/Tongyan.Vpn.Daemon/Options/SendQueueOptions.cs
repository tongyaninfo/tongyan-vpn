using System.Globalization;

namespace Tongyan.Vpn.Daemon.Options;

internal static class SendQueueOptions
{
    internal const string EnvironmentVariable = "TONGYAN_VPN_SEND_QUEUE_FRAMES";
    internal const int DefaultFrames = 32;
    internal const int ControlReserve = 2;
    internal const string TlsBatchVariable = "TONGYAN_VPN_TLS_BATCH_FRAMES";
    internal const string SingleQueueWaitVariable = "TONGYAN_VPN_SINGLE_QUEUE_WAIT_US";
    internal const int TrialBaselineFrames = 128;
    private const string TrialPath = ControlledTrialFile.DirectoryPath + "/send-queue-frames";

    internal static int ReadTrialFrames() => ControlledTrialFile.Read(TrialPath, ReadTrialFrames, TrialBaselineFrames);

    internal static int ReadTrialFrames(Stream stream)
    {
        // 合法值最多五个字节（含 CRLF）；读多一字节，超长内容不能被当作有效前缀。
        Span<byte> bytes = stackalloc byte[6];
        var value = bytes[..stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false)];
        if (value.EndsWith("\r\n"u8)) value = value[..^2];
        else if (value.EndsWith("\n"u8)) value = value[..^1];
        return value.SequenceEqual("256"u8) ? 256 : TrialBaselineFrames;
    }

    internal static int ParseSingleQueueWait(string? value) => value switch
    {
        null or "0" => 0,
        "1000" => 1000,
        _ => throw new InvalidSingleQueueWaitConfigurationException()
    };

    internal static bool ParseTlsBatch(string? value) => value switch
    {
        null or "1" => false,
        "8" => true,
        _ => throw new InvalidTlsBatchConfigurationException()
    };

    internal static int Parse(string? value)
    {
        if (value == null) return DefaultFrames;
        if (int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int frames) && IsSupported(frames))
            return frames;
        throw new InvalidSendQueueConfigurationException();
    }

    internal static int Validate(int frames) => IsSupported(frames) ? frames :
        throw new ArgumentOutOfRangeException(nameof(frames), "Expected 32, 64, 128 or 256 DATA frames.");

    private static bool IsSupported(int frames) => frames is 32 or 64 or 128 or 256;
}

// 可安全打印固定配置名和合法值，异常本身从不携带环境变量原文。
internal sealed class InvalidSendQueueConfigurationException() :
    Exception($"{SendQueueOptions.EnvironmentVariable} must be 32, 64, 128 or 256.");

internal sealed class InvalidTlsBatchConfigurationException() :
    Exception($"{SendQueueOptions.TlsBatchVariable} must be 1 or 8.");

internal sealed class InvalidSingleQueueWaitConfigurationException() :
    Exception($"{SendQueueOptions.SingleQueueWaitVariable} must be 0 or 1000 microseconds.");
