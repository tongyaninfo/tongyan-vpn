using System.Globalization;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private static PasswordPolicy ReadPasswordPolicy(SqliteConnection db, SqliteTransaction? tx) =>
        Rows(db, tx, """
            SELECT minimum_length,require_uppercase,require_lowercase,require_digit,require_symbol,revision
            FROM password_policy WHERE id=1
            """, row => new PasswordPolicy(row.GetInt32(0), row.GetBoolean(1), row.GetBoolean(2), row.GetBoolean(3),
                row.GetBoolean(4), row.GetInt32(5))).Single();

    public PasswordPolicy GetPasswordPolicy()
    {
        using var db = Open();
        return ReadPasswordPolicy(db, null);
    }

    public PasswordPolicy SavePasswordPolicy(PasswordPolicy input, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        if (input.MinimumLength is < PasswordPolicy.MinimumAllowedLength or > PasswordPolicy.MaximumLength || input.Revision < 1)
            throw StoreFault.Invalid("请输入有效的口令最小长度和配置版本。");

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        var current = ReadPasswordPolicy(db, tx);
        if (input.Revision != current.Revision) throw StoreFault.Conflict("密码策略已变更，请刷新后重试。");
        if (input == current)
        {
            tx.Commit();
            return current;
        }
        var saved = input with { Revision = checked(current.Revision + 1) };
        Run(db, tx, """
            UPDATE password_policy SET minimum_length=$p0,require_uppercase=$p1,require_lowercase=$p2,
                require_digit=$p3,require_symbol=$p4,revision=$p5 WHERE id=1
            """, saved.MinimumLength, saved.RequireUppercase, saved.RequireLowercase, saved.RequireDigit,
            saved.RequireSymbol, saved.Revision);
        Audit(db, tx, actor, "security.password_policy.update", FormattableString.Invariant(
            $"revision={saved.Revision} minimumLength={saved.MinimumLength} uppercase={saved.RequireUppercase} lowercase={saved.RequireLowercase} digit={saved.RequireDigit} symbol={saved.RequireSymbol}"),
            new Dictionary<string, string> { ["revision"] = saved.Revision.ToString(CultureInfo.InvariantCulture) });
        CommitWithActivities(tx);
        return saved;
    }

    private static void ValidateUserPassword(string? password, PasswordPolicy policy)
    {
        if (PasswordPolicyValidation.GetViolations(password, policy) != PasswordPolicyViolation.None)
            throw PasswordPolicyFailure();
    }

    private static StoreFault PasswordPolicyFailure() =>
        new(400, "PASSWORD_POLICY_VIOLATION", "口令不符合当前密码策略，请按规则修改后重试。");
}
