using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Tongyan.Vpn.Daemon.Service;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;

if (args is ["--managed-network-kernel-check"])
    return await ManagedNetworkKernelCheck.RunAsync();

const string account = "client-check";
Console.Write("为本次本机测试账号设置临时密码（9–128 个字符）：");
var password = ReadPassword();
if (password.Length > 128 || password.EnumerateRunes().Count() < 9)
{
    Console.Error.WriteLine("密码长度无效。");
    return 1;
}

// 每次使用独立临时目录、合成账号与自签名证书，忽略已部署服务的数据目录设置。
var directory = Directory.CreateTempSubdirectory("tongyan-vpn-client-check-");
var store = new VpnStore(directory.FullName);
store.Migrate();
using var server = new TcpListener(IPAddress.Loopback, 0);
server.Start(8);
int port = ((IPEndPoint)server.LocalEndpoint).Port;
var settings = store.Setup(new SetupRequest("本机登录验证", port, "local-admin",
    Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), "localhost"), out var certificate);
using var leaf = certificate.TargetCertificate;
var groups = new List<string>();
for (var i = 1; i <= 2; i++)
{
    var group = store.SaveGroup(null, new GroupRequest($"local-{i}", $"192.0.{i}.0/28",
        [], [], [], 5, false, 1400, true), "local-admin");
    groups.Add(group.Id);
}
store.SaveUser(null, new UserRequest(account, "User", true, groups.ToArray(), password), "local-admin");
password = string.Empty;
using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(20));
Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
using var device = new NoTunnelDevice();
var registry = new TunnelRegistry(() => 1, (_, _, _) => throw new InvalidOperationException("No test leases"), (_, _) => { }, () => { });
var endpoint = new VpnEndpoint(settings, store.GetVpnGroups, (username, secret, group, source) =>
{
    var identity = store.AuthenticateVpn(username, secret, group, source);
    Console.WriteLine(identity == null ? "登录未通过。" : $"登录通过，已选择 {identity.Group.Name}。");
    return identity;
}, store.ValidateVpnAccess, device, registry);

Console.WriteLine($"Cisco 客户端地址：https://localhost:{port}");
Console.WriteLine($"测试账号：{account}，用户组：local-1、local-2。");
Console.WriteLine($"测试证书 SHA-256：{settings.CertificateFingerprint}");
Console.WriteLine("只验证选组和登录。组策略禁止建立隧道。终端出现“登录通过”即完成；Ctrl+C 结束，20 分钟后自动停止。");
var pending = new List<Task>(8);
try
{
    while (!stop.IsCancellationRequested)
    {
        var socket = await server.AcceptSocketAsync(stop.Token);
        pending.RemoveAll(t => t.IsCompleted);
        if (pending.Count >= 8) socket.Dispose();
        else pending.Add(ServeClient(socket));
    }
}
catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
finally { server.Stop(); await stop.CancelAsync(); await Task.WhenAll(pending); }
return 0;

async Task ServeClient(Socket socket)
{
    using (socket)
    {
        try { await endpoint.ServeAsync(socket, () => certificate, stop.Token); }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException or System.Security.Authentication.AuthenticationException)
        { /* 客户端关闭、TLS 信任失败与超时都只影响该连接。 */ }
    }
}

static string ReadPassword()
{
    if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
    var value = new StringBuilder();
    for (;;)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return value.ToString(); }
        if (key.Key == ConsoleKey.Backspace && value.Length > 0) value.Length--;
        else if (!char.IsControl(key.KeyChar) && value.Length < 129) value.Append(key.KeyChar);
    }
}

// 两个组均使用空访问清单，CONNECT 在分配地址前被生产策略拒绝；测试进程没有宿主设备。
sealed class NoTunnelDevice : ITunnelDevice
{
    public int ReadPacket(byte[] buffer) => throw new NotSupportedException();
    public bool TryWrite(ReadOnlySpan<byte> packet) => throw new NotSupportedException();
    public void Dispose() { }
}
