using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class PasswordPolicyRoutes
{
    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        const string path = "/settings/password-policy";
        routes.MapGet(path, () => VpnApplication.Ok(store.GetPasswordPolicy()));
        routes.MapPut(path, (PasswordPolicy input, HttpContext ctx) =>
        {
            var saved = store.SavePasswordPolicy(input, AdminBoundary.Actor(ctx).Username,
                ctx.Request.Cookies[AdminBoundary.Cookie]!);
            if (saved.Revision == input.Revision) ctx.Items.Remove("auditOperation");
            return VpnApplication.Ok(saved);
        });
    }
}
