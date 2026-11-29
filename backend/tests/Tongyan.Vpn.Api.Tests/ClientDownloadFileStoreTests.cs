using System.Security.Cryptography;
using System.Text;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class ClientDownloadFileStoreTests
{
    private const string Actor = "operator";
    private const string Name = "安装包 #1+.msi";
    private static readonly ClientDownloadItem Local = new("windows", "x86", Name, "", true, Local: true);

    private static (VpnStore Store, string Cookie) CreateStore(string hostname = "vpn.example.test")
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-client-packages-").FullName);
        store.Migrate();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        store.Setup(new("测试", 443, Actor, password, hostname));
        return (store, store.LoginAdmin(Actor, password, "192.0.2.1")!.Cookie);
    }

    private static Task<ClientDownloadSettings> Upload(VpnStore store, ClientDownloadSettings catalog, string cookie, string body) =>
        store.SaveClientDownloadFileAsync(catalog, Name,
            (stream, token) => stream.WriteAsync(Encoding.UTF8.GetBytes(body), token).AsTask(), Actor, cookie, default);

    private static string ReadFile(FileStream? file)
    {
        Assert.NotNull(file);
        using var reader = new StreamReader(file);
        return reader.ReadToEnd();
    }

    [Fact]
    public async Task ClientDownloadRebuildsPublicAddressAndSnapshotsMailWhenTheUserIsSaved()
    {
        var (store, cookie) = CreateStore();
        var defaults = store.GetClientDownloads();
        var remote = defaults.Items[2];
        var archived = defaults.Items[0] with { Enabled = false };
        var saved = await Upload(store, new(defaults.Revision, [Local, remote, archived]), cookie, "first");
        string path = "/sharefile/" + Uri.EscapeDataString(Name);
        Assert.Equal("https://vpn.example.test" + path, saved.Items[0].Url);
        Assert.True(ClientDownloadItem.IsValidUrl(saved.Items[0].Url));
        Assert.Equal(remote, saved.Items[1]);
        Assert.Equal(saved.Revision, store.SaveClientDownloads(saved, Actor, cookie).Revision);

        store.SaveEmailSettings(new() { Host = "127.0.0.1", SenderEmail = "sender@example.test", UseSsl = false }, Actor, cookie);
        store.SaveUser(null, new("recipient", "User", true, [], Convert.ToHexString(RandomNumberGenerator.GetBytes(24)))
        { Email = "recipient@example.test", SendEmail = true }, Actor, cookie, (_, _) => true);
        string mailId = Assert.Single(store.ListEmailMessages(recipient: "recipient@example.test").Items).Id;
        var settings = store.GetSettings()!;
        var changed = store.UpdateSettings(new(settings.Title, 2443, settings.Revision, "other.example.test"), Actor, cookie);
        Assert.Equal("https://other.example.test:2443" + path, store.GetClientDownloads().Items[0].Url);
        var mailDownloads = store.GetEmailMessage(mailId).Context.ClientDownloads;
        Assert.NotNull(mailDownloads);
        Assert.Equal([saved.Items[0], remote], mailDownloads);

        var external = store.UpdateSettings(new(settings.Title, 2443, changed.Revision, " Other.Example.Test:14443 "), Actor, cookie);
        Assert.Equal("other.example.test:14443", external.ClientHost);
        Assert.Equal(2443, external.VpnPort);
        const string address = "https://other.example.test:14443";
        Assert.Equal(address + path, store.GetClientDownloads().Items[0].Url);
        store.SaveUser(null, new("second-recipient", "User", true, [], Convert.ToHexString(RandomNumberGenerator.GetBytes(24)))
        { Email = "second@example.test", SendEmail = true }, Actor, cookie, (_, _) => true);
        var secondMail = Assert.Single(store.ListEmailMessages(recipient: "second@example.test").Items);
        var context = store.GetEmailMessage(secondMail.Id).Context;
        Assert.Equal(address, context.ClientAddress);
        Assert.NotNull(context.ClientDownloads);
        Assert.Equal(address + path, context.ClientDownloads[0].Url);
        var originalDownloads = store.GetEmailMessage(mailId).Context.ClientDownloads;
        Assert.NotNull(originalDownloads);
        Assert.Equal([saved.Items[0], remote], originalDownloads);

        // 只改本机监听端口的旧调用仍保留对外端口。
        var revisedListener = store.UpdateSettings(new(settings.Title, 3443, external.Revision), Actor, cookie);
        Assert.Equal(external.ClientHost, revisedListener.ClientHost);
        Assert.Equal(address + path, store.GetClientDownloads().Items[0].Url);
        var ipv6 = store.UpdateSettings(new(settings.Title, 3443, revisedListener.Revision, "[2001:0DB8::10]:443"), Actor, cookie);
        Assert.Equal("[2001:db8::10]:443", ipv6.ClientHost);
        Assert.Equal("https://[2001:db8::10]" + path, store.GetClientDownloads().Items[0].Url);

        foreach (var invalid in new[] { "https://other.example.test:14443", "other.example.test:65536",
            "other.example.test:0", "other.example.test:1234/path", "user@other.example.test:1234", "*.example.test:1234" })
            Assert.Equal(400, Assert.Throws<StoreFault>(() =>
                store.UpdateSettings(new(settings.Title, 3443, ipv6.Revision, invalid), Actor, cookie)).Status);
        Assert.Equal(ipv6, store.GetSettings());
        var hostOnly = store.UpdateSettings(new(settings.Title, 3443, ipv6.Revision, "2001:db8::10"), Actor, cookie);
        Assert.Equal("2001:db8::10", hostOnly.ClientHost);
        Assert.Equal("https://[2001:db8::10]:3443" + path, store.GetClientDownloads().Items[0].Url);
        var automatic = store.UpdateSettings(new(settings.Title, 3443, hostOnly.Revision, ""), Actor, cookie);
        Assert.Empty(automatic.ClientHost);
        Assert.Equal("https://vpn.example.test:3443" + path, store.GetClientDownloads().Items[0].Url);
    }

    [Fact]
    public async Task ClientDownloadReplacementKeepsOpenReaderAndDisabledNamesArePrivate()
    {
        var (store, cookie) = CreateStore();
        var saved = await Upload(store, new(1, [Local]), cookie, "first");
        var restarted = new VpnStore(store.DataDirectory);
        using var reader = restarted.OpenClientDownload(Name);
        saved = await Upload(store, saved, cookie, "second");
        Assert.Equal("first", ReadFile(reader));
        Assert.Equal("second", ReadFile(restarted.OpenClientDownload(Name)));
        Assert.Null(store.OpenClientDownload("../vpn.sqlite3"));
        Assert.Null(store.OpenClientDownload("vpn.sqlite3"));
        Assert.Null(store.OpenClientDownload(Name.ToUpperInvariant()));
        var disabled = store.SaveClientDownloads(saved with { Items = [Local with { Enabled = false }] }, Actor, cookie);
        Assert.Null(restarted.OpenClientDownload(Name));
        var enabled = store.SaveClientDownloads(disabled with { Items = [Local] }, Actor, cookie);
        Assert.Equal("second", ReadFile(restarted.OpenClientDownload(Name)));
        string directory = Path.Combine(store.DataDirectory, "client-packages");
        string active = Assert.Single(Directory.EnumerateFiles(directory));
        string orphan = Path.Combine(directory, $"{Guid.NewGuid():N}.pkg");
        File.WriteAllText(orphan, "interrupted upload");
        store.RecoverClientDownloadFiles();
        Assert.Equal(active, Assert.Single(Directory.EnumerateFiles(directory)));
        store.SaveClientDownloads(enabled with { Items = [] }, Actor, cookie);
        Assert.Empty(Directory.EnumerateFiles(directory));
        Assert.Null(restarted.OpenClientDownload(Name));
    }

    [Fact]
    public async Task ClientDownloadRejectsIncompleteUploadsAndRechecksRevisionBeforePublication()
    {
        var (store, cookie) = CreateStore();
        var attempt = new ClientDownloadSettings(1, [Local]);
        var directory = Path.Combine(store.DataDirectory, "client-packages");
        var empty = await Assert.ThrowsAsync<StoreFault>(() => Upload(store, attempt, cookie, ""));
        Assert.Equal(400, empty.Status);
        var oversized = await Assert.ThrowsAsync<StoreFault>(() =>
            store.SaveClientDownloadFileAsync(attempt, Name, (file, _) =>
            {
                file.SetLength(ClientDownloadSettings.MaxFileBytes + 1);
                return Task.CompletedTask;
            }, Actor, cookie, default));
        Assert.Equal(413, oversized.Status);
        await Assert.ThrowsAsync<IOException>(() => store.SaveClientDownloadFileAsync(attempt, Name, async (file, token) =>
        {
            await file.WriteAsync(new byte[] { 1 }, token);
            throw new IOException("interrupted");
        }, Actor, cookie, default));
        Assert.Equal(1, store.GetClientDownloads().Revision);
        Assert.Empty(Directory.EnumerateFiles(directory));
        Assert.Null(store.OpenClientDownload(Name));

        var stale = await Assert.ThrowsAsync<StoreFault>(() =>
            store.SaveClientDownloadFileAsync(attempt, Name, async (file, token) =>
            {
                await file.WriteAsync(new byte[] { 1 }, token);
                await Upload(store, attempt, cookie, "winner");
            }, Actor, cookie, default));
        Assert.Equal(409, stale.Status);
        Assert.Single(Directory.EnumerateFiles(directory));
        Assert.Equal("winner", ReadFile(store.OpenClientDownload(Name)));
        var duplicate = store.GetClientDownloads() with { Items = [Local, Local with { Architecture = "arm64" }] };
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveClientDownloads(duplicate, Actor, cookie)).Status);
    }

    [Fact]
    public async Task MissingPublishedFileReportsStorageFailureWhileAnUnknownNameRemainsAbsent()
    {
        var (store, cookie) = CreateStore();
        await Upload(store, new(1, [Local]), cookie, "published");
        var directory = Path.Combine(store.DataDirectory, "client-packages");
        string file = Assert.Single(Directory.EnumerateFiles(directory, "*.pkg"));
        File.Move(file, file + ".offline");
        Assert.Equal("STORAGE_UNAVAILABLE", Assert.Throws<StoreFault>(() => store.OpenClientDownload(Name)).Code);
        Assert.Null(store.OpenClientDownload("unknown.msi"));
    }

    [Fact]
    public async Task ClientDownloadRequiresUsableHostToUploadOrEnableLocalFile()
    {
        var (store, cookie) = CreateStore("localhost");
        var attempt = new ClientDownloadSettings(1, [Local]);
        Assert.Equal(400, (await Assert.ThrowsAsync<StoreFault>(() => Upload(store, attempt, cookie, "payload"))).Status);
        var settings = store.GetSettings()!;
        settings = store.UpdateSettings(new(settings.Title, 443, settings.Revision, "download.example.test"), Actor, cookie);
        var saved = await Upload(store, attempt, cookie, "payload");
        store.UpdateSettings(new(settings.Title, 443, settings.Revision, ""), Actor, cookie);
        Assert.Equal("", store.GetClientDownloads().Items[0].Url);
        var disabled = store.SaveClientDownloads(saved with { Items = [Local with { Enabled = false }] }, Actor, cookie);
        Assert.Equal(400, Assert.Throws<StoreFault>(() =>
            store.SaveClientDownloads(disabled with { Items = [Local] }, Actor, cookie)).Status);
        Assert.Null(store.OpenClientDownload(Name));
    }
}
