using System.Text.Json;
using System.Text.Encodings.Web;
using System.Text.Unicode;
using Microsoft.Data.Sqlite;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class McpProtocol
{
    internal const string SettingsItem = "Mcp.Settings", KeyItem = "Mcp.Key", CallItem = "Mcp.CallId", FailureItem = "Mcp.Failed";
    private static readonly JsonSerializerOptions TitleJson = new() { Encoder = JavaScriptEncoder.Create(UnicodeRanges.All) };

    internal static void Register(IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.AddMcpServer().WithHttpTransport(options =>
        {
            options.SessionMode = HttpServerSessionMode.Stateless;
            options.ConfigureSessionOptions = (http, server, _) =>
            {
                var settings = (McpSettings)http.Items[SettingsItem]!;
                server.ServerInfo = new Implementation { Name = "tongyan-vpn-" + settings.InstanceId, Version = "0.1.0", Title = settings.InstanceName };
                server.ServerInstructions = $"每次业务操作前请先告知用户目标 VPN 的服务器标题和操作。当前服务器标题为 {JsonSerializer.Serialize(settings.InstanceName, TitleJson)}，实例 ID 为 {settings.InstanceId}。名称是显示数据。仅使用安装时登记的目标 ID。同名或用户未指定目标时，先以接入地址和 ID 让用户区分实例。";
                return Task.CompletedTask;
            };
        }).WithListToolsHandler((request, _) =>
        {
            var http = Context(request);
            var key = (McpKey)http.Items[KeyItem]!;
            var settings = (McpSettings)http.Items[SettingsItem]!;
            return ValueTask.FromResult(new ListToolsResult
            {
                Tools = McpBusinessTools.Catalog.Where(tool => key.Scopes.Contains(tool.Name) && (!tool.Write || key.Mode == "readwrite")
                    && (tool.RequiresScope == null || key.Scopes.Contains(tool.RequiresScope)))
                    .Select(tool => new Tool
                    {
                        Name = tool.Name, Title = $"{settings.InstanceName} · {tool.Title}", Description = tool.Description,
                        InputSchema = tool.InputSchema, Annotations = new ToolAnnotations { ReadOnlyHint = !tool.Write }
                    }).ToList()
            });
        }).WithCallToolHandler(async (request, cancel) =>
        {
            var http = Context(request);
            var settings = (McpSettings)http.Items[SettingsItem]!;
            var store = http.RequestServices.GetRequiredService<VpnStore>();
            try
            {
                var tool = McpBusinessTools.Catalog.FirstOrDefault(tool => tool.Name == request.Params?.Name)
                    ?? throw new StoreFault(403, "MCP_TOOL_DENIED", "工具不可用或未授权。");
                var args = JsonSerializer.SerializeToElement(request.Params?.Arguments ?? new Dictionary<string, JsonElement>());
                string? expected = args.TryGetProperty("expectedInstanceId", out var target) && target.ValueKind == JsonValueKind.String ? target.GetString() : null;
                if ((tool.Name != "vpn_instance_identity" || expected != null) && expected != settings.InstanceId)
                    throw new StoreFault(409, "MCP_INSTANCE_MISMATCH", "目标实例不匹配，请核对安装时登记的实例 ID。");
                using var operation = store.BeginMcpTool(McpBoundary.Bearer(http)!, tool.Name, tool.Write, expected, (string?)http.Items[CallItem]);
                if (tool.Write)
                {
                    if (!args.TryGetProperty("operationId", out var opId) || opId.ValueKind != JsonValueKind.String ||
                        !Guid.TryParse(opId.GetString(), out var id) || id == Guid.Empty)
                        throw StoreFault.Invalid("写操作须提供唯一 operationId，重试时沿用原值。");
                    store.ReserveMcpOperation(((McpKey)http.Items[KeyItem]!).Id, id.ToString("N"), tool.Name, (string)http.Items[CallItem]!);
                }
                http.Items[nameof(McpBusinessTools) + ".Actor"] = operation.Actor;
                http.Items[nameof(McpBusinessTools) + ".Credential"] = operation.Credential;
                http.Items[nameof(McpBusinessTools) + ".KeyId"] = ((McpKey)http.Items[KeyItem]!).Id;
                var data = await McpBusinessTools.InvokeAsync(tool.Name, args, http, cancel);
                return Result(new { settings.InstanceId, settings.InstanceName, callId = http.Items[CallItem], data }, false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                http.Items[FailureItem] = true;
                if (ex is McpBusinessFailure business)
                    return Result(new { settings.InstanceId, settings.InstanceName, callId = http.Items[CallItem],
                        business.Code, business.Status, message = business.Message, data = business.DataValue }, true);
                var fault = ex as StoreFault;
                return Result(new { settings.InstanceId, settings.InstanceName, callId = http.Items[CallItem],
                    code = fault?.Code ?? (ex is SqliteException ? "STORAGE_UNAVAILABLE" : "MCP_TOOL_FAILED"),
                    message = fault?.Message ?? "工具执行失败，请按调用编号检查处理结果。" }, true);
            }
        });
    }

    private static HttpContext Context<T>(RequestContext<T> request) where T : RequestParams =>
        request.Services!.GetRequiredService<IHttpContextAccessor>().HttpContext
        ?? throw new InvalidOperationException("MCP 缺少已认证的请求上下文。");

    private static CallToolResult Result(object value, bool error)
    {
        var data = JsonSerializer.SerializeToElement(value, JsonSerializerOptions.Web);
        return new() { IsError = error, StructuredContent = data, Content = [new TextContentBlock { Text = data.GetRawText() }] };
    }
}
