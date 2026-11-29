using System.Net.Sockets;
using System.Text.Json;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Service.impl;

public sealed class TunnelClient(string dataDirectory)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    internal string SocketPath { get; } = Path.Combine(dataDirectory, "daemon.sock");

    public Task<TunnelIpcResponse> Send(TunnelIpcRequest request, CancellationToken cancel) =>
        Send(request, cancel, TimeSpan.FromSeconds(5));

    internal async Task<TunnelIpcResponse> Send(TunnelIpcRequest request, CancellationToken cancel, TimeSpan wait)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(wait);
        try
        {
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath), timeout.Token);
            using var stream = new NetworkStream(socket);
            await stream.WriteAsync(JsonSerializer.SerializeToUtf8Bytes(request, Json), timeout.Token);
            await stream.WriteAsync(new byte[] { 10 }, timeout.Token);
            // UDS 边界也要限制大小和等待时间，不信任无限长的行或错误的请求关联。
            using var output = new MemoryStream();
            var buffer = new byte[4096];
            while (output.Length <= 1024 * 1024)
            {
                int read = await stream.ReadAsync(buffer, timeout.Token);
                if (read == 0) break;
                int end = Array.IndexOf(buffer, (byte)10, 0, read);
                output.Write(buffer, 0, end < 0 ? read : end);
                if (end < 0) continue;
                if (output.Length > 1024 * 1024) break;
                var response = JsonSerializer.Deserialize<TunnelIpcResponse>(output.ToArray(), Json);
                if (response?.RequestId == request.RequestId) return response;
                break;
            }
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested) { }
        catch (SocketException) { }
        catch (ArgumentOutOfRangeException) { /* 平台的 Unix 套接字路径长度上限。 */ }
        catch (IOException) { }
        catch (JsonException) { }
        throw new StoreFault(503, "TUNNEL_UNAVAILABLE", "数据面暂不可用。");
    }
}
