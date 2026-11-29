using System.Text.Json;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public void UserChangesQueueOneMessageForTheSavedAddressAndRemainAtomic()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        var adminPassword = Password();
        store.Setup(Setup(adminPassword));
        var admin = store.LoginAdmin("operator", adminPassword, "192.0.2.1")!;
        // 只启用本地队列，不启动发送进程。用户通知可独立于运维自动通知。
        store.SaveEmailSettings(new EmailSettingsRequest
        {
            Host = "smtp.example.test", SenderEmail = "vpn@example.test",
            Recipients = ["ops@example.test"], UseSsl = false
        }, "operator", admin.Cookie);
        var first = store.SaveGroup(null, Group(), "operator");
        var second = store.SaveGroup(null, Group() with { Name = "second", AddressPool = "10.44.0.0/24" }, "operator");
        var request = new UserRequest("member", "User", true, [first.Id, second.Id], Password())
            { Email = "member@example.test", SendEmail = true };
        var config = store.GetSettings()!;
        var configured = store.UpdateSettings(new(config.Title, config.VpnPort, config.Revision, "vpn-access.example.test"), "operator");
        // 旧管理台只修改端口时，也需保留另外配置的接入主机。
        var changedPort = store.UpdateSettings(new(config.Title, 8444, configured.Revision), "operator");
        Assert.Equal("vpn-access.example.test", changedPort.ClientHost);
        Assert.Equal(config.Hostname, changedPort.Hostname);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.UpdateSettings(
            new(config.Title, 8444, changedPort.Revision, "https://vpn.example.test:8444/path"), "operator")).Status);
        var created = store.SaveUser(null, request, "operator", stageEmailPassword: (_, password) => password == request.Password);
        Assert.True(created.EmailNotificationQueued);
        Assert.Equal("queued", created.EmailNotificationStatus);
        var firstMail = Assert.Single(store.ListEmailMessages().Items);
        Assert.Equal("member@example.test", firstMail.Recipient);
        var firstContext = store.GetEmailMessage(firstMail.Id).Context;
        Assert.Equal("https://vpn-access.example.test:8444", firstContext.ClientAddress);
        Assert.Equal(new[] { second.Name, first.Name }, firstContext.GroupNames);
        Assert.Equal(first.Id, store.AuthenticateVpn("member", request.Password!, first.Name)!.Group.Id);
        Assert.Equal(second.Id, store.AuthenticateVpn("member", request.Password!, second.Name)!.Group.Id);
        var authRevision = store.ValidateVpnAccess(created.Id, first.Name)!.UserRevision;
        var unchangedRequest = request with { GroupIds = [second.Id, first.Id], Revision = created.Revision, Password = null };
        var unchanged = store.SaveUser(created.Id, unchangedRequest, "operator");
        Assert.Equal("unchanged", unchanged.EmailNotificationStatus);
        Assert.Single(store.ListEmailMessages().Items);
        var emailEdit = unchangedRequest with { Email = "new@example.test", Revision = unchanged.Revision };
        var updated = store.SaveUser(created.Id, emailEdit, "operator");
        Assert.Equal("queued", updated.EmailNotificationStatus);
        Assert.Equal(authRevision, store.ValidateVpnAccess(created.Id, first.Name)!.UserRevision);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.SaveUser(created.Id, emailEdit, "operator")).Status);
        Assert.Equal(2, store.ListEmailMessages().Total);
        var changedMail = Assert.Single(store.ListEmailMessages(kind: "userUpdated").Items);
        Assert.Equal("new@example.test", changedMail.Recipient);
        var detail = store.GetEmailMessage(changedMail.Id);
        Assert.Equal(new[] { "邮箱地址" }, detail.Context.Changes);

        var reset = emailEdit with { Password = Password(), Revision = updated.Revision, Confirmed = true, Reason = "测试原因" };
        var passwordEdit = store.SaveUser(created.Id, reset, "operator", stageEmailPassword: (_, password) => password == reset.Password);
        Assert.True(passwordEdit.EmailNotificationQueued);
        Assert.Equal(3, store.ListEmailMessages().Total);
        var details = store.ListEmailMessages(kind: "userUpdated").Items.Select(message => store.GetEmailMessage(message.Id));
        var resetDetail = Assert.Single(details, item => item.Context.Changes.Contains("登录密码已重置"));
        string snapshot = JsonSerializer.Serialize(resetDetail.Context);
        Assert.DoesNotContain(reset.Password!, snapshot);
        Assert.DoesNotContain(reset.Reason!, string.Join(" ", resetDetail.Context.Changes));
        var skipped = store.SaveUser(created.Id, emailEdit with { Revision = passwordEdit.Revision, GroupIds = [second.Id], SendEmail = false }, "operator");
        Assert.Equal("skipped", skipped.EmailNotificationStatus);
        Assert.Equal(new[] { second.Id }, skipped.GroupIds);
        Assert.Null(store.ValidateVpnAccess(created.Id, first.Name));
        Assert.NotNull(store.ValidateVpnAccess(created.Id, second.Name));
        Assert.Equal(3, store.ListEmailMessages().Total);
    }

    [Fact]
    public void OptionalEmailSupportsLegacyOmissionExplicitClearAndUnconfiguredSmtp()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        store.Setup(Setup(Password()));
        var request = new UserRequest("member", "User", true, [], Password()) { Email = "member@example.test", SendEmail = true };
        var user = store.SaveUser(null, request, "operator");
        Assert.Equal("unconfigured", user.EmailNotificationStatus);
        var legacy = new UserRequest("member", "User", true, [], Revision: user.Revision);
        var oldClientJson = JsonSerializer.SerializeToNode(legacy, JsonSerializerOptions.Web)!.AsObject();
        Assert.False(oldClientJson.ContainsKey("email"));
        var saved = store.SaveUser(user.Id, oldClientJson.Deserialize<UserRequest>(JsonSerializerOptions.Web)!, "operator");
        Assert.Equal(user.Email, saved.Email);
        var invalid = legacy with { Revision = saved.Revision, Email = "member@example.test\r\nBcc:other@example.test" };
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveUser(user.Id, invalid, "operator")).Status);
        oldClientJson["revision"] = saved.Revision;
        oldClientJson["email"] = null;
        oldClientJson["sendEmail"] = true;
        var cleared = store.SaveUser(user.Id, oldClientJson.Deserialize<UserRequest>(JsonSerializerOptions.Web)!, "operator");
        Assert.Null(cleared.Email);
        Assert.Equal("no-email", cleared.EmailNotificationStatus);
        Assert.Equal(0, store.ListEmailMessages().Total);
    }
}
