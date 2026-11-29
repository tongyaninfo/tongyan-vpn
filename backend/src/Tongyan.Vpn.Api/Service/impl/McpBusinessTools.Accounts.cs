using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Service.impl;

internal static partial class McpBusinessTools
{
    private const string Accounts = "用户";
    private const string AdminAccounts = "管理员账户（敏感）";
    private sealed record NewUser(string Username, string Password, string? Email = null);
    private sealed record Profile(string Id, int Revision, string Username, string? Email = null);
    private sealed record Access(string Id, int Revision, string[] GroupIds, bool AllowMultiLogin,
        bool AllowIntraGroupAccess, bool AllowCrossGroupAccess);
    private sealed record NewPassword(string Id, int Revision, string Password, string Reason, bool Confirmed);
    private sealed record RoleChange(string Id, int Revision, string Role, bool Confirmed);
    private sealed record GroupPolicy(string Name, string AddressPool, string[] Dns, string[] ExcludedRoutes,
        string[] AllowedNetworks, int SessionTimeoutMinutes, bool FullTunnel, int Mtu,
        string WelcomeBanner = "", bool AllowIntraGroupAccess = true)
    {
        internal GroupRequest ToRequest(int revision, bool enabled) =>
            new(Name, AddressPool, Dns, ExcludedRoutes, AllowedNetworks, SessionTimeoutMinutes, FullTunnel, Mtu, enabled, revision)
                { WelcomeBanner = WelcomeBanner, AllowIntraGroupAccess = AllowIntraGroupAccess };
    }
    private sealed record EditGroup(string Id, int Revision, GroupPolicy Policy);

    private static IEnumerable<Registration> AccountTools()
    {
        yield return Tool<Pagination>("vpn_users_list", Accounts, "查询账号列表", false,
            (c,a) => c.Store.ListUsers(a.Page, a.PageSize));
        yield return Tool<ById>("vpn_user_get", Accounts, "查询账号、所属组与访问设置", false,
            (c,a) => c.Store.GetBusinessUser(a.Id));
        foreach (var tool in AccountWrites(false).Concat(AccountWrites(true))) yield return tool;
        yield return Tool<RoleChange>("vpn_user_set_role", AdminAccounts, "授予或撤销管理员身份", true, (c,a) =>
        {
            Confirm(a.Confirmed);
            var user = c.Store.GetBusinessUser(a.Id);
            return UserReceipt(c.Store.SaveUser(a.Id, Existing(user, a.Revision) with { Role = a.Role }, c.Actor, c.Credential));
        });
        const string groups = "用户组与网络策略";
        yield return Tool<Pagination>("vpn_groups_list", groups, "查询用户组、地址池与网络策略", false,
            (c,a) => c.Store.ListGroups(a.Page, a.PageSize));
        yield return Tool<ById>("vpn_group_get", groups, "查看用户组策略详情", false,
            (c,a) => c.Store.GetBusinessGroup(a.Id));
        yield return Tool<GroupPolicy>("vpn_group_create", groups, "创建用户组", true, (c,a) =>
            GroupReceipt(c.Store.SaveGroup(null, a.ToRequest(0, true), c.Actor, c.Credential)));
        yield return Tool<EditGroup>("vpn_group_policy", groups, "修改用户组和网络策略", true, (c,a) =>
        {
            var group = c.Store.GetBusinessGroup(a.Id);
            EnsureRevision(group.Revision, a.Revision);
            return GroupReceipt(c.Store.SaveGroup(a.Id, a.Policy.ToRequest(a.Revision, group.Enabled), c.Actor, c.Credential));
        });
        yield return Tool<Toggle>("vpn_group_set_enabled", groups, "启用或停用用户组", true,
            (c,a) => GroupReceipt(c.Store.SetBusinessGroupEnabled(a.Id, a.Revision, a.Enabled, c.Actor, c.Credential)));
        yield return Tool<Removal>("vpn_group_delete", groups, "删除空用户组", true, (c,a) =>
        {
            Confirm(a.Confirmed);
            c.Store.DeleteGroup(a.Id, a.Revision, c.Actor, c.Credential);
            return true;
        });
    }
    private static IEnumerable<Registration> AccountWrites(bool admin)
    {
        string prefix = admin ? "vpn_admin_" : "vpn_user_";
        string label = admin ? "管理员" : "普通用户";
        string group = admin ? AdminAccounts : Accounts;
        string role = admin ? "Admin" : "User";
        foreach (var tool in WithNotification<NewUser>(prefix + "create", group, "创建" + label,
            (_, a) => (null, new UserRequest(a.Username, role, true, [], a.Password) { Email = a.Email }))) yield return tool;
        foreach (var tool in WithNotification<Profile>(prefix + "profile", group, "修改" + label + "资料", (c,a) =>
        {
            var user = Account(c, a.Id, role);
            return (a.Id, Existing(user, a.Revision) with { Username = a.Username, Email = a.Email ?? user.Email });
        })) yield return tool;
        yield return Tool<Toggle>(prefix + "set_enabled", group, "启用或停用" + label, true, (c,a) =>
        {
            var user = Account(c, a.Id, role);
            return UserReceipt(c.Store.SaveUser(a.Id, Existing(user, a.Revision) with { Enabled = a.Enabled }, c.Actor, c.Credential));
        });
        foreach (var tool in WithNotification<Access>(prefix + "set_access", group, "设置" + label + "所属组、多端与互访权限", (c,a) =>
        {
            var user = Account(c, a.Id, role);
            return (a.Id, Existing(user, a.Revision) with { GroupIds = a.GroupIds, AllowMultiLogin = a.AllowMultiLogin,
                AllowIntraGroupAccess = a.AllowIntraGroupAccess, AllowCrossGroupAccess = a.AllowCrossGroupAccess });
        })) yield return tool;
        foreach (var tool in WithNotification<NewPassword>(prefix + "reset_password", group, "重置" + label + "口令", (c,a) =>
        {
            var user = Account(c, a.Id, role);
            return (a.Id, Existing(user, a.Revision) with { Password = a.Password, Confirmed = a.Confirmed, Reason = a.Reason });
        })) yield return tool;
        yield return Tool<Removal>(prefix + "delete", group, "删除" + label, true, (c,a) =>
        {
            Confirm(a.Confirmed);
            EnsureRevision(Account(c, a.Id, role).Revision, a.Revision);
            c.Store.DeleteUser(a.Id, a.Revision, c.Actor, c.Credential);
            return true;
        });
    }
    private static IEnumerable<Registration> WithNotification<T>(string name, string group, string title,
        Func<Call, T, (string? Id, UserRequest Request)> request) where T : class
    {
        foreach (bool notify in new[] { false, true })
        {
            var item = Tool<T>(notify ? name + "_notify" : name, group, notify ? title + "并发送账号邮件" : title, true,
                (c, args) =>
                {
                    var (id, change) = request(c, args);
                    var saved = VpnApplication.SaveAccountAndNotify(id, change with { SendEmail = notify },
                        c.Store, c.Service<MemoryUserMailPasswords>(), c.Actor, c.Credential);
                    if (!notify) return UserReceipt(saved);
                    return new { saved.Id, saved.Revision, saved.EmailNotificationQueued, saved.EmailNotificationStatus,
                        saved.EmailNotificationId };
                }, notify ? title + "并向保存后的账号邮箱发送变更通知。创建或重置口令的邮件包含新密码。" +
                    "返回邮件受理状态和记录 ID；投递结果由邮件详情工具查询。" : title);
            yield return notify ? item with { Tool = item.Tool with { RequiresScope = name } } : item;
        }
    }

    // 写权限可以单独勾选。回执不附带账号最近来源 IP、其他成员或整份组策略。
    private static object UserReceipt(UserInfo user) => new { user.Id, user.Revision };
    private static object GroupReceipt(GroupInfo group) => new { group.Id, group.Revision };

    private static UserInfo Account(Call c, string id, string role)
    {
        var user = c.Store.GetBusinessUser(id);
        if (user.Role != role) throw new StoreFault(403, "MCP_ACCOUNT_ROLE", "该工具无权操作目标账号角色。");
        return user;
    }
    private static void EnsureRevision(int actual, int expected)
    {
        if (actual != expected) throw StoreFault.Conflict("记录修订已变更，请刷新后重试。");
    }
    private static UserRequest Existing(UserInfo user, int revision)
    {
        EnsureRevision(user.Revision, revision);
        // 对客户端仅开放该动作的字段，其余状态从同一修订快照取回。写事务再次检查修订。
        return new(user.Username, user.Role, user.Enabled, user.GroupIds, Revision: revision)
        {
            Email = user.Email, AllowMultiLogin = user.AllowMultiLogin, AllowIntraGroupAccess = user.AllowIntraGroupAccess,
            AllowCrossGroupAccess = user.AllowCrossGroupAccess
        };
    }
}
