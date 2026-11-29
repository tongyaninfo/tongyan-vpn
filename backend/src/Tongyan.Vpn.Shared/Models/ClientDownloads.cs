using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace Tongyan.Vpn.Shared.Models;

public sealed record ClientDownloadItem(string Os, string Architecture, string FileName, string Url, bool Enabled, bool Local = false)
{
    public const string SharePathPrefix = "/sharefile/";

    public static bool IsValidFileName([NotNullWhen(true)] string? name) =>
        name is { Length: > 0 and <= 255 } && !string.IsNullOrWhiteSpace(name) && name is not ("." or "..") &&
        !name.Any(c => char.IsControl(c) || c is '/' or '\\');

    // 单个路径段按 UTF-8 字节限制，与 Linux 的常用文件名上限一致。
    public static bool IsValidLocalFileName([NotNullWhen(true)] string? name) =>
        IsValidFileName(name) && Encoding.UTF8.GetByteCount(name) <= 255;

    // 下载链接仅作为 HTTPS 导航使用，保留对象存储路径大小写和已有转义。
    public static bool IsValidUrl(string? url)
    {
        const string prefix = "https://";
        if (url is not { Length: > 0 and <= 2048 } || !url.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            url.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c == '\\')) return false;
        // Uri.UserInfo 对空用户信息也返回空字符串，所以同时拒绝主机部分出现的 @。
        int delimiter = url.IndexOfAny(['/', '?', '#', '@'], prefix.Length);
        return (delimiter < 0 || url[delimiter] != '@') &&
            Uri.TryCreate(url, UriKind.Absolute, out var parsed) &&
            // .NET 会将百分号编码的非 ASCII 文件名按 IRI 处理，此时还可用规范绝对地址逐字核对。
            (parsed.IsWellFormedOriginalString() || string.Equals(parsed.AbsoluteUri, url, StringComparison.Ordinal)) &&
            parsed.Scheme == Uri.UriSchemeHttps && parsed.Host.Length != 0;
    }

    public string PlatformLabel()
    {
        var os = Os switch { "windows" => "Windows", "macos" => "macOS", "android" => "Android", "linux" => "Linux", _ => Os };
        return Architecture switch { "x86" => os + " x86 系列", "arm64" => os + " ARM64", _ => os };
    }
}

public sealed record ClientDownloadSettings(int Revision, ClientDownloadItem[] Items)
{
    public const int MaxItems = 12;
    public const int MaxFileBytes = 256 * 1024 * 1024;
}

public static class ClientDownloadDefaults
{
    private const string PublicBase = "https://pub-c90d9c1d86a84463851ab6b8a65a1d87.r2.dev/";

    // 每次生成独立清单，防止编辑草稿修改默认值。iOS 使用 App Store 搜索指引。
    public static ClientDownloadSettings Create() => new(1,
    [
        File("windows", "x86", "cisco-secure-client-win.msi"),
        File("windows", "arm64", "cisco-secure-client-win-arm64-5.0.01242.msi"),
        File("macos", "any", "cisco-secure-client-macos.dmg"),
        File("android", "any", "CiscoSecureClientAnyConnect.apk")
    ]);

    private static ClientDownloadItem File(string os, string architecture, string name) =>
        new(os, architecture, name, PublicBase + name, true);
}
