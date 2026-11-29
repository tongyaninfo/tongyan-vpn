using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class McpBusinessToolsTests
{
    [Fact]
    public void CatalogExposesOnlyTypedActionsAndMandatoryIdentityAndOperationFields()
    {
        var tools = McpBusinessTools.Catalog;
        Assert.Equal(tools.Count, tools.Select(x => x.Name).Distinct().Count());
        Assert.Contains(tools, t => t.Name == "vpn_certificate_rotate" && t.Write);
        var notifications = tools.Where(t => t.RequiresScope != null).ToArray();
        Assert.Equal(8, notifications.Length);
        foreach (var combination in notifications)
        {
            Assert.Equal(combination.RequiresScope + "_notify", combination.Name);
            Assert.Contains(tools, t => t.Name == combination.RequiresScope && t.Write && t.RequiresScope == null);
        }
        Assert.DoesNotContain(tools, t => t.Name.Contains("raw") || t.Name.Contains("shell"));
        foreach (var tool in tools)
        {
            Assert.Equal("object", tool.InputSchema.GetProperty("type").GetString());
            Assert.False(tool.InputSchema.GetProperty("additionalProperties").GetBoolean());
            var required = tool.InputSchema.TryGetProperty("required", out var fields)
                ? fields.EnumerateArray().Select(x => x.GetString()).ToHashSet() : [];
            Assert.Equal(tool.Name != "vpn_instance_identity", required.Contains("expectedInstanceId"));
            Assert.Equal(tool.Write, required.Contains("operationId"));
        }
        var profile = tools.Single(t => t.Name == "vpn_user_profile").InputSchema.GetProperty("properties");
        Assert.False(profile.TryGetProperty("role", out _));
        Assert.False(profile.TryGetProperty("password", out _));
        Assert.True(profile.TryGetProperty("username", out _));
    }

    [Fact]
    public async Task AccountWritesCannotCrossAdminFieldsAndStaticIpTransferUsesRealBusinessServices()
    {
        var data = Directory.CreateTempSubdirectory("tongyan-mcp-business-").FullName;
        await using var app = VpnApplication.Build([], b => b.Configuration["Vpn:DataDirectory"] = data);
        var store = app.Services.GetRequiredService<VpnStore>();
        const string owner = "administrator";
        string ownerPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(21));
        store.Setup(new("同名实例", 1443, owner, ownerPassword, "vpn.example.test"));
        var admin = store.LoginAdmin(owner, ownerPassword, "local")!;
        var state = store.GetMcpSettings();
        store.UpdateMcpSettings(true, 30, state.Revision, owner, admin.Cookie);
        var map = McpBusinessTools.Catalog.ToDictionary(t => t.Name, t => t.Write);
        var scopes = map.Keys.ToArray();
        McpIssuedKey Issue(string name) => store.CreateMcpKey(new(name, "readwrite", scopes, null), map, owner, admin.Cookie);
        var first = Issue("运维一");
        var second = Issue("运维二");
        async Task<JsonElement> Invoke(string name, object body, McpIssuedKey? issued = null)
        {
            var key = issued ?? first;
            using var op = store.BeginMcpTool(key.Secret, name, map[name], state.InstanceId);
            var ctx = new DefaultHttpContext { RequestServices = app.Services };
            ctx.Items[nameof(McpBusinessTools) + ".Actor"] = op.Actor;
            ctx.Items[nameof(McpBusinessTools) + ".Credential"] = op.Credential;
            ctx.Items[nameof(McpBusinessTools) + ".KeyId"] = op.KeyId;
            return JsonSerializer.SerializeToElement(await McpBusinessTools.InvokeAsync(name,
                JsonSerializer.SerializeToElement(body), ctx, CancellationToken.None), JsonSerializerOptions.Web);
        }
        var identityOnly = store.CreateMcpKey(new("只读实例", "read", ["vpn_instance_identity"], null), map, owner, admin.Cookie);
        foreach (var tool in McpBusinessTools.Catalog)
        {
            // 每个登记叶子都必须带合同处理；全授权的调用遇到未声明字段，在触发业务副作用前拒绝。
            var invalid = await Assert.ThrowsAsync<StoreFault>(() => Invoke(tool.Name, new { unexpectedField = true }));
            Assert.Equal(400, invalid.Status);
            if (tool.Name != "vpn_instance_identity")
                Assert.Equal(403, Assert.Throws<StoreFault>(() =>
                    store.BeginMcpTool(identityOnly.Secret, tool.Name, tool.Write, state.InstanceId)).Status);
        }
        var user = await Invoke("vpn_user_create", new { username = "labuser", password = ownerPassword });
        string userId = user.GetProperty("id").GetString()!;
        int revision = user.GetProperty("revision").GetInt32();
        Assert.False(user.TryGetProperty("lastVpnLoginIp", out _));
        Assert.False(user.TryGetProperty("groupIds", out _));
        var inject = await Assert.ThrowsAsync<StoreFault>(() => Invoke("vpn_user_profile", new { id = userId, revision, username = "labuser", role = "Admin" }));
        Assert.Equal(400, inject.Status);
        Assert.Equal(403, (await Assert.ThrowsAsync<StoreFault>(() => Invoke("vpn_user_profile",
            new { id = admin.Identity.Id, revision = 1, username = "other" }))).Status);
        var group = await Invoke("vpn_group_create", new { name = "lab", addressPool = "10.19.0.0/24", dns = Array.Empty<string>(),
            excludedRoutes = Array.Empty<string>(), allowedNetworks = new[] { "10.19.1.0/24" }, sessionTimeoutMinutes = 5, fullTunnel = false, mtu = 1400 });
        string groupId = group.GetProperty("id").GetString()!;
        var updatedGroup = await Invoke("vpn_group_set_enabled", new { id = groupId, revision = 1, enabled = true });
        Assert.Equal(2, updatedGroup.GetProperty("revision").GetInt32());
        await Invoke("vpn_user_set_access", new { id = userId, revision, groupIds = new[] { groupId },
            allowMultiLogin = true, allowIntraGroupAccess = false, allowCrossGroupAccess = false });
        var csv = Encoding.UTF8.GetBytes("username,group,ip\nlabuser,lab,10.19.0.22\n");
        var lease = await Invoke("vpn_static_ip_import", new { stage = "begin", size = csv.Length, sha256 = Convert.ToHexString(SHA256.HashData(csv)) });
        string transferId = lease.GetProperty("transferId").GetString()!;
        var append = new { stage = "append", transferId, offset = 0, base64 = Convert.ToBase64String(csv) };
        Assert.Equal(404, (await Assert.ThrowsAsync<StoreFault>(() => Invoke("vpn_static_ip_import", append, second))).Status);
        await Invoke("vpn_static_ip_import", append);
        await Invoke("vpn_static_ip_import", append);
        var imported = await Invoke("vpn_static_ip_import", new { stage = "commit", transferId });
        Assert.Equal(1, imported.GetProperty("count").GetInt32());
        var download = await Invoke("vpn_static_ip_export", new { transfer = new { stage = "begin" } });
        string csvId = download.GetProperty("transferId").GetString()!;
        var chunk = await Invoke("vpn_static_ip_export", new { transfer = new { stage = "read", transferId = csvId, offset = 0 } });
        Assert.Contains("10.19.0.22", Encoding.UTF8.GetString(Convert.FromBase64String(chunk.GetProperty("base64").GetString()!)));
        await Invoke("vpn_static_ip_export", new { transfer = new { stage = "close", transferId = csvId } });
        var item = await Invoke("vpn_backup_create", new { format = "json" });
        var backup = await Invoke("vpn_backup_download", new { transfer = new { stage = "begin" }, id = item.GetProperty("id").GetString() });
        Assert.True(backup.GetProperty("size").GetInt64() > 0);
        var transfer = backup.GetProperty("transferId").GetString()!;
        var original = await Invoke("vpn_backup_download", new { transfer = new { stage = "read", transferId = transfer, offset = 0 } });
        var raw = original.GetProperty("base64").GetString()!;
        var bytes = Convert.FromBase64String(raw);
        var upload = await Invoke("vpn_backup_import", new { transfer = new { stage = "begin",
            size = bytes.Length, sha256 = Convert.ToHexString(SHA256.HashData(bytes)) } });
        var handle = upload.GetProperty("transferId").GetString()!;
        await Invoke("vpn_backup_import", new { transfer = new { stage = "append", transferId = handle, offset = 0, base64 = raw } });
        var duplicate = await Invoke("vpn_backup_import", new { transfer = new { stage = "commit", transferId = handle }, format = "json" });
        string backupId = duplicate.GetProperty("id").GetString()!;
        var preview = await Invoke("vpn_backup_preview", new { id = backupId });
        var restored = await Invoke("vpn_backup_restore", new { id = backupId, sha256 = preview.GetProperty("sha256").GetString(),
            targetRevision = preview.GetProperty("targetRevision").GetString(), confirmed = true });
        Assert.True(restored.GetProperty("restored").GetBoolean());
        Assert.Equal(state.InstanceId, store.GetMcpSettings().InstanceId);
        Assert.Equal(first.Key.Id, store.AuthenticateMcp(first.Secret).Id);
        await Invoke("vpn_backup_download", new { transfer = new { stage = "close", transferId = transfer } });

        var installer = Encoding.UTF8.GetBytes("synthetic-client-package");
        var file = await Invoke("vpn_installer_upload", new { transfer = new { stage = "begin", size = installer.Length,
            sha256 = Convert.ToHexString(SHA256.HashData(installer)) } });
        handle = file.GetProperty("transferId").GetString()!;
        await Invoke("vpn_installer_upload", new { transfer = new { stage = "append", transferId = handle,
            offset = 0, base64 = Convert.ToBase64String(installer) } });
        var published = await Invoke("vpn_installer_upload", new { transfer = new { stage = "commit", transferId = handle },
            fileName = "client-check", os = "linux", architecture = "any", enabled = true, revision = store.GetClientDownloads().Revision });
        Assert.Equal("client-check", published.GetProperty("item").GetProperty("fileName").GetString());
        using var publishedFile = store.OpenClientDownload("client-check");
        Assert.NotNull(publishedFile);
        var received = new byte[installer.Length];
        publishedFile.ReadExactly(received);
        Assert.Equal(installer, received);

        var receipt = await Invoke("vpn_listener_status", new { });
        Assert.Equal("unavailable", receipt.GetProperty("state").GetString());
        Assert.Equal(503, (await Assert.ThrowsAsync<StoreFault>(() => Invoke("vpn_sessions_list", new { }))).Status);
        using var cert = VpnStore.CreateSelfSigned("example.test");
        using var privateKey = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPrivateKey(cert);
        var changed = await Invoke("vpn_certificate_rotate", new { certificatePem = cert.ExportCertificatePem(),
            privateKeyPem = privateKey!.ExportPkcs8PrivateKeyPem(), revision = store.GetSettings()!.Revision, confirmed = true });
        Assert.True(changed.TryGetProperty("certificateInfo", out _));
        // 不启动邮件 Worker。分别校验组合操作真正进入已有队列以及口令交接，全程无外部投递。
        await Invoke("vpn_email_configure", new { host = "smtp.example.test", senderEmail = "vpn@example.test",
            useSsl = false, revision = store.GetEmailSettings().Revision });
        var notification = await Invoke("vpn_user_create_notify", new { username = "notify-user", email = "recipient@example.test", password = ownerPassword });
        Assert.True(notification.GetProperty("emailNotificationQueued").GetBoolean());
        string notificationId = notification.GetProperty("emailNotificationId").GetString()!;
        string notifiedUser = notification.GetProperty("id").GetString()!;
        Assert.Equal("recipient@example.test", store.GetEmailMessage(notificationId).Record.Recipient);
        bool passwordStaged = app.Services.GetRequiredService<MemoryUserMailPasswords>().Read(notificationId) == ownerPassword;
        Assert.True(passwordStaged);
        var unchanged = await Invoke("vpn_user_profile_notify", new { id = notifiedUser, revision = 1, username = "notify-user" });
        Assert.Equal("unchanged", unchanged.GetProperty("emailNotificationStatus").GetString());
        var grouped = await Invoke("vpn_user_set_access_notify", new { id = notifiedUser, revision = 2, groupIds = new[] {groupId},
            allowMultiLogin = true, allowIntraGroupAccess = true, allowCrossGroupAccess = false });
        Assert.True(grouped.GetProperty("emailNotificationQueued").GetBoolean());
        var newSecret = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        var reset = await Invoke("vpn_user_reset_password_notify", new { id = notifiedUser, revision = 3, password = newSecret,
            confirmed = true, reason = "合成账号验证" });
        bool resetStaged = app.Services.GetRequiredService<MemoryUserMailPasswords>().Read(
            reset.GetProperty("emailNotificationId").GetString()!) == newSecret;
        Assert.True(resetStaged);
        Assert.False(reset.TryGetProperty("password", out _));


    }
}
