namespace Tongyan.Vpn.Shared.Models;

public sealed record PasswordPolicy(int MinimumLength, bool RequireUppercase, bool RequireLowercase,
    bool RequireDigit, bool RequireSymbol, int Revision)
{
    public const int MinimumAllowedLength = 1;
    public const int DefaultMinimumLength = 9;
    public const int MaximumLength = 128;
    public static PasswordPolicy Default { get; } = new(DefaultMinimumLength, false, false, false, false, 1);
}

[Flags]
public enum PasswordPolicyViolation
{
    None = 0,
    Length = 1,
    Uppercase = 2,
    Lowercase = 4,
    Digit = 8,
    Symbol = 16
}
