using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Storage.Common;

internal static class CredentialHash
{
    private const int Iterations = 600000;
    public static bool AcceptsInput([NotNullWhen(true)] string? password) =>
        password is { Length: > 0 and <= PasswordPolicy.MaximumLength };

    public static void ValidateInitialPassword(string? password)
    {
        // 首次初始化沿用默认策略。账号管理在事务中读取管理员已保存的策略。
        if (PasswordPolicyValidation.GetViolations(password, PasswordPolicy.Default) != PasswordPolicyViolation.None)
            throw StoreFault.Invalid($"口令长度必须在 {PasswordPolicy.DefaultMinimumLength} 到 {PasswordPolicy.MaximumLength} 个字符之间。");
    }
    public static string Encode(string password)
    {
        if (!AcceptsInput(password)) throw StoreFault.Invalid("口令为空或超出长度上限。");
        var salt = RandomNumberGenerator.GetBytes(16);
        var derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
        return $"v1.{Convert.ToBase64String(salt)}.{Convert.ToBase64String(derived)}";
    }
    public static bool Verify(string password, string encoded)
    {
        if (!AcceptsInput(password)) return false;
        var parts = encoded.Split('.');
        if (parts.Length != 3 || parts[0] != "v1") return false;
        var result = Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(parts[1]), Iterations, HashAlgorithmName.SHA256, 32);
        return CryptographicOperations.FixedTimeEquals(result, Convert.FromBase64String(parts[2]));
    }
    public static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
