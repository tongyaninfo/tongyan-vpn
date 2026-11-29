namespace Tongyan.Vpn.Shared.Common;

public static class TunNameValidation
{
    // 兼容安装阶段接受的现有名称，包括以连字符或下划线开头的名称。
    public static bool IsExistingName(string? name) => name is { Length: >= 1 and <= 15 } &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    public static bool IsNewName(string? name) => IsExistingName(name) &&
        char.IsAsciiLetterOrDigit(name![0]) && name != "vpn0";

    public static bool IsRevision(string? revision) => revision is { Length: 32 } && Guid.TryParseExact(revision, "N", out _);
}
