using Microsoft.AspNetCore.SignalR;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed class AdminRealtimeHub(AdminRealtimeWorker worker, VpnStore store) : Hub
{
    public override Task OnConnectedAsync()
    {
        var http = Context.GetHttpContext();
        var digest = store.ActiveAdminSessionDigest(http?.Request.Cookies[AdminBoundary.Cookie]);
        if (digest == null)
        {
            Context.Abort();
            return Task.CompletedTask;
        }
        // 推送端仅保留会话摘要，用原有管理登录状态复核，浏览器不需要申请另一份访问凭据。
        worker.Connected(Context.ConnectionId, digest, Context.Abort);
        return base.OnConnectedAsync();
    }

    public override Task OnDisconnectedAsync(Exception? exception)
    {
        worker.Disconnected(Context.ConnectionId);
        return base.OnDisconnectedAsync(exception);
    }
}
