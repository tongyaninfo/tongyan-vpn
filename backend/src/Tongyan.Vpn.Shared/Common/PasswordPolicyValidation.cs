using System.Globalization;
using System.Text;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Shared.Common;

public static class PasswordPolicyValidation
{
    public static PasswordPolicyViolation GetViolations(string? password, PasswordPolicy policy)
    {
        // 登录接口按 UTF-16 限制输入容量。最小长度以及字符类型按 Unicode 码点判定。
        if (password is not { Length: > 0 and <= PasswordPolicy.MaximumLength }) return PasswordPolicyViolation.Length;

        var missing = PasswordPolicyViolation.None;
        if (policy.RequireUppercase) missing |= PasswordPolicyViolation.Uppercase;
        if (policy.RequireLowercase) missing |= PasswordPolicyViolation.Lowercase;
        if (policy.RequireDigit) missing |= PasswordPolicyViolation.Digit;
        if (policy.RequireSymbol) missing |= PasswordPolicyViolation.Symbol;

        int length = 0;
        foreach (var rune in password.EnumerateRunes())
        {
            length++;
            missing &= ~(Rune.GetUnicodeCategory(rune) switch
            {
                UnicodeCategory.UppercaseLetter => PasswordPolicyViolation.Uppercase,
                UnicodeCategory.LowercaseLetter => PasswordPolicyViolation.Lowercase,
                UnicodeCategory.DecimalDigitNumber => PasswordPolicyViolation.Digit,
                // 空白和控制字符不可用来满足特殊字符要求。
                >= UnicodeCategory.ConnectorPunctuation and <= UnicodeCategory.OtherSymbol => PasswordPolicyViolation.Symbol,
                _ => PasswordPolicyViolation.None
            });
        }
        return length < policy.MinimumLength ? missing | PasswordPolicyViolation.Length : missing;
    }
}
