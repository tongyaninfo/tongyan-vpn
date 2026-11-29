using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed class ManagementListenerSettings
{
    private const string InitialEndpoint = "TongyanManagement";
    private const string SetupEndpoint = "TongyanSetupTarget";
    private const string PortConflict = "VPN 与管理服务端口不能相同。";
    private readonly object gate = new();
    private readonly SemaphoreSlim setupGate = new(1, 1);
    private readonly Dictionary<int, int> reservedVpnPorts = [];
    private readonly VpnStore store;
    private readonly IPAddress address;
    private readonly int? mcpHttpPort;
    private readonly ListenerConfiguration endpoints = new();
    private ManagementPortState saved;
    private int listeningPort;

    internal ManagementListenerSettings(VpnStore store, IPAddress address, int fallbackPort, int? mcpHttpPort)
    {
        this.store = store;
        this.address = address;
        this.mcpHttpPort = mcpHttpPort;
        saved = store.IsInitialized() ? store.ReadManagementPort() ?? new(fallbackPort, 0) : new(fallbackPort, 0);
        listeningPort = saved.Port;
        if (listeningPort == mcpHttpPort || saved.Revision > 0 && store.GetSettings()?.VpnPort == listeningPort)
            throw new InvalidOperationException("管理 HTTPS 端口与其他服务端口冲突，请检查实例配置。");
        SetEndpoints(listeningPort, null);
    }

    internal int ListeningPort => Volatile.Read(ref listeningPort);

    internal void Configure(KestrelServerOptions options, IConfiguration configuration, ServerTlsIdentity identity)
    {
        var source = new ConfigurationBuilder().AddConfiguration(configuration).Add(endpoints).Build();
        options.Configure(source, reloadOnChange: true)
            .Endpoint(InitialEndpoint, ConfigureTls)
            .Endpoint(SetupEndpoint, ConfigureTls);

        void ConfigureTls(EndpointConfiguration endpoint) => endpoint.ListenOptions.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = _ => ValueTask.FromResult(new SslServerAuthenticationOptions
            {
                ServerCertificateContext = identity.Current,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            }),
        });
    }

    internal ManagementListenerStatus Status()
    {
        lock (gate) return new(saved.Port, ListeningPort, saved.Revision);
    }

    internal ManagementListenerStatus Save(ManagementListenerRequest input, string actor, string cookie)
    {
        lock (gate)
        {
            if (input.Revision != saved.Revision) throw StoreFault.Conflict("记录已变更或不存在，请刷新后重试。");
            if (input.Port == saved.Port) return Status();
            if (!input.Confirmed) throw StoreFault.Invalid("请确认修改管理 HTTPS 端口。");
            ValidateManagementPort(input.Port, store.GetSettings()!.VpnPort);
            if (input.Port != ListeningPort) CheckAvailable(input.Port);
            var next = new ManagementPortState(input.Port, checked(saved.Revision + 1));
            store.RecordAudit(actor, "management.listener.request", $"port={next.Port} revision={next.Revision}", cookie,
                new Dictionary<string, string>
                {
                    ["port"] = next.Port.ToString(CultureInfo.InvariantCulture),
                    ["revision"] = next.Revision.ToString(CultureInfo.InvariantCulture),
                });
            store.WriteManagementPort(next);
            saved = next;
            return Status();
        }
    }

    internal async Task<ServerSettings> InitializeAsync(SetupRequest input, ServerTlsIdentity identity,
        HttpContext context, IServerAddressesFeature? addresses)
    {
        await setupGate.WaitAsync(context.RequestAborted);
        int original = ListeningPort;
        int port = input.ManagementPort ?? original;
        bool switching = port != original;
        bool opened = false;
        try
        {
            if (store.IsInitialized()) throw StoreFault.Conflict("系统已完成初始化。");
            ValidateVpnPort(input.VpnPort);
            ValidateManagementPort(port, input.VpnPort);
            if (switching)
            {
                CheckAvailable(port);
                // 保留当前监听，先确认 Kestrel 已绑定新的 HTTPS 入口，再写入首位管理员。
                opened = true;
                SetEndpoints(original, port);
                string expected = Url("https", port);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                deadline.CancelAfter(TimeSpan.FromSeconds(3));
                try
                {
                    while (addresses?.Addresses.Contains(expected) != true)
                        await Task.Delay(TimeSpan.FromMilliseconds(20), deadline.Token);
                }
                catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
                {
                    CheckAvailable(port);
                    throw BindFailed();
                }
            }

            lock (gate)
            {
                var next = new ManagementPortState(port, switching ? 1 : 0);
                // 启动时仅在 SQLite 已初始化时读取本文件。设置事务失败时可重试并覆盖上次暂存值。
                if (switching || store.ReadManagementPort() != null) store.WriteManagementPort(next);
                var result = identity.Initialize(input with { ManagementPort = port });
                saved = next;
                Volatile.Write(ref listeningPort, port);
                if (switching)
                    context.Response.OnCompleted(() =>
                    {
                        SetEndpoints(null, port);
                        return Task.CompletedTask;
                    });
                return result with { ManagementPort = port };
            }
        }
        catch
        {
            if (opened) SetEndpoints(original, null);
            throw;
        }
        finally { setupGate.Release(); }
    }

    internal void ValidateVpnPort(int vpnPort, string? conflictMessage = null)
    {
        lock (gate) CheckVpnPort(vpnPort, conflictMessage);
    }

    internal T WithVpnPort<T>(int vpnPort, Func<T> operation, string? conflictMessage = null)
    {
        lock (gate)
        {
            CheckVpnPort(vpnPort, conflictMessage);
            return operation();
        }
    }

    private void CheckVpnPort(int vpnPort, string? conflictMessage)
    {
        if (vpnPort == ListeningPort || vpnPort == saved.Port || vpnPort == mcpHttpPort)
            throw StoreFault.Invalid(conflictMessage ?? PortConflict);
    }

    internal IDisposable ReserveVpnPort(int vpnPort) => WithVpnPort(vpnPort, () =>
    {
        reservedVpnPorts[vpnPort] = reservedVpnPorts.GetValueOrDefault(vpnPort) + 1;
        return new Reservation(this, vpnPort);
    });

    private void ValidateManagementPort(int port, int vpnPort)
    {
        if (port is < 1 or > 65535)
            throw StoreFault.Invalid("管理 HTTPS 端口须在 1 至 65535 之间。");
        if (port == vpnPort || port == mcpHttpPort || reservedVpnPorts.ContainsKey(port))
            throw StoreFault.Invalid("管理 HTTPS 端口与 VPN 或 MCP 端口冲突。");
    }

    private void CheckAvailable(int port)
    {
        try
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            if (address.Equals(IPAddress.IPv6Any)) socket.DualMode = true;
            socket.Bind(new IPEndPoint(address, port));
        }
        catch (SocketException error) when (error.SocketErrorCode == SocketError.AddressAlreadyInUse)
        { throw new StoreFault(409, "MANAGEMENT_PORT_IN_USE", "管理 HTTPS 端口被占用，请选择其他端口。"); }
        catch (SocketException) { throw BindFailed(); }
    }

    private static StoreFault BindFailed() => new(503, "MANAGEMENT_PORT_BIND_FAILED", "管理 HTTPS 端口绑定失败，请检查监听权限和配置。");

    private string Url(string scheme, int port) => $"{scheme}://{new IPEndPoint(address, port)}";

    private void SetEndpoints(int? initial, int? setup)
    {
        var values = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        // 通过命名端点的回调挂载 TLS，沿用现有的逐连接证书热加载。
        if (initial is int a) values[$"Endpoints:{InitialEndpoint}:Url"] = Url("http", a);
        if (setup is int b) values[$"Endpoints:{SetupEndpoint}:Url"] = Url("http", b);
        endpoints.Publish(values);
    }

    private sealed class ListenerConfiguration : ConfigurationProvider, IConfigurationSource
    {
        public IConfigurationProvider Build(IConfigurationBuilder builder) => this;
        internal void Publish(Dictionary<string, string?> values)
        {
            Data = values;
            OnReload();
        }
    }

    private sealed class Reservation(ManagementListenerSettings owner, int port) : IDisposable
    {
        public void Dispose()
        {
            lock (owner.gate)
            {
                if (owner.reservedVpnPorts[port] == 1) owner.reservedVpnPorts.Remove(port);
                else owner.reservedVpnPorts[port]--;
            }
        }
    }
}
