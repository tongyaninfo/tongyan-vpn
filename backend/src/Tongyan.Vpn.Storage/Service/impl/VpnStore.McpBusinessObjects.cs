using System.Text.Json;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public (long Users, long Groups, long AdminEvents) GetBusinessOverviewCounts()
    {
        // 从一次 SQLite 快照取聚合数，不把未授权的账号、组或审计明细展开给总览工具。
        using var db = Open();
        return Rows(db, null, "SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM vpn_groups),(SELECT count(*) FROM audit)",
            r => (r.GetInt64(0), r.GetInt64(1), r.GetInt64(2))).Single();
    }

    public UserInfo GetBusinessUser(string id)
    {
        using var db = Open();
        return Rows(db, null, $"SELECT {UserColumns} FROM users u WHERE u.id=$p0", ReadUser, Id(id)).SingleOrDefault()
            ?? throw StoreFault.Missing();
    }

    public GroupInfo GetBusinessGroup(string id)
    {
        using var db = Open();
        return Rows(db, null, $"SELECT {GroupColumns} FROM vpn_groups g WHERE g.id=$p0", ReadGroup, Id(id)).SingleOrDefault()
            ?? throw StoreFault.Missing();
    }

    // 只改变启用状态。旧全量组可能仍有受限 ACL，不能在启停时经由策略编辑把它改成全网。
    public GroupInfo SetBusinessGroupEnabled(string groupId, int revision, bool enabled, string actor, string credential)
    {
        var id = Id(groupId);
        using var db = Open();
        using var tx = db.BeginTransaction();
        RequireAdmin(db, tx, actor, credential, "vpn_group_set_enabled");
        CheckRevision(Run(db, tx, "UPDATE vpn_groups SET enabled=$p0,revision=revision+1 WHERE id=$p1 AND revision=$p2",
            enabled, id, revision));
        var result = Rows(db, tx, $"SELECT {GroupColumns} FROM vpn_groups g WHERE g.id=$p0", ReadGroup, id).Single();
        Audit(db, tx, actor, "group.update", groupId, TargetFields(groupId));
        Run(db, tx, "INSERT INTO policy_versions VALUES($p0,$p1,$p2,$p3)", id, result.Revision, JsonSerializer.Serialize(result), Now());
        CommitWithActivities(tx);
        return result;
    }
}
