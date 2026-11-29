using System.Globalization;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public IPLocationSettings GetIPLocationSettings()
    {
        using var db = Open();
        return Rows(db, null, """
            SELECT ip_location_enabled,ip_location_protocol,ip_location_host,ip_location_port,
              ip_location_database,ip_location_timeout,ip_location_revision FROM settings WHERE id=1
            """, row => new IPLocationSettings(row.GetBoolean(0), row.GetString(1), row.GetString(2),
                row.GetInt32(3), row.GetString(4), row.GetDouble(5), row.GetInt64(6))).SingleOrDefault() ?? new();
    }

    public IPLocationSettings SaveIPLocationSettings(IPLocationSettings settings, string actor, string cookie)
    {
        if (!IPLocationSettingsValidation.TryNormalize(settings, out var normalized))
            throw new StoreFault(400, "IP_LOCATION_INVALID", "请填写有效主机、端口、数据库和 0.1 至 30 秒的解析超时。");

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        var changed = Run(db, tx, """
            UPDATE settings SET ip_location_enabled=$p0,ip_location_protocol=$p1,ip_location_host=$p2,
              ip_location_port=$p3,ip_location_database=$p4,ip_location_timeout=$p5,
              ip_location_revision=ip_location_revision+1 WHERE id=1 AND ip_location_revision=$p6
            """, normalized.Enabled, normalized.Protocol, normalized.Host, normalized.Port, normalized.Database,
                normalized.TimeoutSeconds, normalized.Revision);
        if (changed != 1) throw new StoreFault(409, "REVISION_CONFLICT", "归属地配置已变更，请刷新后重试。");

        // 配置与可靠审计同一事务提交。审计只记录状态、库名和修订号。
        var saved = normalized with { Revision = normalized.Revision + 1 };
        Audit(db, tx, actor, "security.ip_location.update", $"enabled={saved.Enabled}, database={saved.Database}",
            new Dictionary<string, string> { ["revision"] = saved.Revision.ToString(CultureInfo.InvariantCulture) });
        CommitWithActivities(tx);
        return saved;
    }
}
