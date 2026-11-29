using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Extensions;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Middleware;

/// <summary>独立于管理 Cookie 的协议入口。先持久记录接收，再执行工具；完整响应落库后才交给客户端。</summary>
internal sealed class McpBoundary(VpnStore store, McpNetwork network, McpCleanupWorker cleanup, TimeProvider clock)
{
    private const int RequestLimit = 256 * 1024;
    private static readonly HashSet<string> ProtocolMethods = new(StringComparer.Ordinal)
    {
        "server/discover", "initialize", "notifications/initialized", "notifications/cancelled", "ping", "tools/list", "tools/call"
    };
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly SemaphoreSlim slots = new(32);
    private readonly Dictionary<string, int> attempts = new(StringComparer.Ordinal);
    private long minute;

    internal static string? Bearer(HttpContext http) =>
        http.Request.Headers.Authorization.Count == 1 &&
        AuthenticationHeaderValue.TryParse(http.Request.Headers.Authorization.ToString(), out var auth) &&
        auth.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ? auth.Parameter : null;

    internal async Task Invoke(HttpContext http, RequestDelegate next)
    {
        var originalResponse = http.Response.Body;
        var originalRequest = http.Request.Body;
        using var requestBytes = new MemoryStream();
        using var responseBytes = new LimitedResponse();
        http.Response.Body = responseBytes;
        http.Response.Headers.CacheControl = "no-store, private";
        http.Response.Headers.XContentTypeOptions = "nosniff";
        string? callId = null, method = null, tool = null;
        McpKey? key = null;
        bool slot = slots.Wait(0);
        bool success = false;
        JsonElement? rpcId = null;
        try
        {
            store.EnsureMcpAuditCapacity();
            bool incomplete = false;
            try
            {
                var buffer = new byte[8192];
                int length;
                while (slot && (length = await originalRequest.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, RequestLimit + 1L - requestBytes.Length)), http.RequestAborted)) != 0)
                {
                    requestBytes.Write(buffer, 0, length);
                    if (requestBytes.Length > RequestLimit) { incomplete = true; break; }
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException) { incomplete = true; }

            var settings = store.GetMcpSettings();
            var source = network.SourceIp(http);
            string body = RawText(requestBytes);
            Identify(requestBytes, out method, out tool, out rpcId);
            callId = store.BeginMcpCall(new(settings.InstanceId, settings.InstanceName, source, http.Request.Method,
                http.Request.GetEncodedUrl(), Headers(http.Request.Headers), body, http.Connection.RemoteIpAddress?.ToString()));
            http.Items[McpProtocol.CallItem] = callId;
            http.Response.Headers["X-MCP-Call-Id"] = callId;
            try
            {
                if (!string.Equals(http.Request.Path.Value, "/mcp", StringComparison.OrdinalIgnoreCase))
                    throw new StoreFault(404, "MCP_PATH", "MCP 端点不存在。");
                if (!http.Request.IsHttps && (network.HttpPort is null || http.Connection.LocalPort != network.HttpPort))
                    throw new StoreFault(403, "MCP_HTTP_DISABLED", "请使用已配置的 MCP 入口。");
                if (incomplete) throw new StoreFault(413, "MCP_INCOMPLETE", $"请求超过限制或传输中断，已接收 {requestBytes.Length} 字节。");
                if (!slot) throw new StoreFault(429, "MCP_BUSY", "MCP 并发请求已满，已记录请求头，未接收正文。");
                if (!settings.Enabled) throw new StoreFault(503, "MCP_STOPPED", "此实例的 MCP 服务已停止。");
                if (!AllowedOrigin(http.Request)) throw new StoreFault(403, "MCP_ORIGIN", "请求来源不匹配。");
                bool limited = IsLimited(source);
                if (limited) throw new StoreFault(429, "MCP_RATE_LIMIT", "此来源认证失败过多，请稍后重试。");
                try { key = store.AuthenticateMcp(Bearer(http)); }
                catch (StoreFault fault) when (fault.Status == 401) { Failed(source); throw; }
                store.IdentifyMcpCall(callId, key.Id, key.Name, method, tool);
                http.Items[McpProtocol.KeyItem] = key;
                http.Items[McpProtocol.SettingsItem] = settings;
                requestBytes.Position = 0;
                http.Request.Body = requestBytes;
                await next(http);
                await http.Response.BodyWriter.FlushAsync();
                success = http.Response.StatusCode is >= 200 and < 300 && !http.Items.ContainsKey(McpProtocol.FailureItem)
                    && !RpcFailed(RawText(responseBytes));
            }
            catch (StoreFault fault)
            {
                key ??= store.FindMcpAuditKey(Bearer(http));
                await Error(http, responseBytes, fault.Status, fault.Code, fault.Message, rpcId);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                await Error(http, responseBytes, 503, "MCP_UNCONFIRMED", "调用未确认完成，请按调用编号核对结果。", rpcId);
            }
            http.Response.Headers.CacheControl = "no-store, private";
            http.Response.Headers.Date = DateTimeOffset.UtcNow.ToString("R");
            if (http.Response.StatusCode is not (204 or 304) && !http.Response.Headers.ContainsKey("Transfer-Encoding"))
                http.Response.ContentLength = responseBytes.Length;
            store.FinishMcpCall(callId, key?.Id, key?.Name, method, tool, http.Response.StatusCode, success,
                Headers(http.Response.Headers), RawText(responseBytes));
            cleanup.AuditAvailable(true);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            cleanup.AuditAvailable(false);
            await Error(http, responseBytes, 503, "MCP_AUDIT_UNAVAILABLE", callId == null
                ? "调用审计暂不可用。" : "调用结果未完成审计，请按调用编号核对，勿重复提交。", rpcId);
        }
        finally
        {
            http.Request.Body = originalRequest;
            http.Response.Body = originalResponse;
            if (slot) slots.Release();
        }
        responseBytes.Position = 0;
        await responseBytes.CopyToAsync(originalResponse, http.RequestAborted);
    }

    private static async Task Error(HttpContext http, MemoryStream stream, int status, string code, string message, JsonElement? id)
    {
        stream.SetLength(0);
        http.Response.StatusCode = status;
        http.Response.ContentLength = null;
        http.Response.ContentType = "application/json; charset=utf-8";
        if (status == 401) http.Response.Headers.WWWAuthenticate = "Bearer";
        await JsonSerializer.SerializeAsync(stream, new { jsonrpc = "2.0", id, error = new { code = -32000, message, data = new { code } } });
    }

    private static string Headers(IHeaderDictionary headers) =>
        JsonSerializer.Serialize(headers.ToDictionary(x => x.Key, x => x.Value.ToArray()));

    private static string RawText(MemoryStream bytes)
    {
        var span = bytes.GetBuffer().AsSpan(0, (int)bytes.Length);
        try { return Utf8.GetString(span); }
        catch (DecoderFallbackException) { return "base64:" + Convert.ToBase64String(span); }
    }

    private static void Identify(MemoryStream buffer, out string? method, out string? tool, out JsonElement? id)
    {
        method = null; tool = null; id = null;
        try
        {
            using var json = JsonDocument.Parse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length));
            var root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;
            if (root.TryGetProperty("id", out var value) && value.ValueKind is JsonValueKind.String or JsonValueKind.Number) id = value.Clone();
            if (root.TryGetProperty("method", out value) && value.ValueKind == JsonValueKind.String) method = value.GetString();
            if (method == "tools/call" && root.TryGetProperty("params", out value) && value.ValueKind == JsonValueKind.Object &&
                value.TryGetProperty("name", out var name) && name.ValueKind == JsonValueKind.String) tool = name.GetString();
            // 未识别的任意输入仍在加密原文中；只把服务认识的动作写入可搜索摘要。
            if (method != null && !ProtocolMethods.Contains(method)) method = "unknown";
            if (tool is string requestedTool && !McpBusinessTools.Catalog.Any(x => x.Name == requestedTool)) tool = "unknown";
        }
        catch (JsonException) { /* 原始请求交由 SDK 判定并生成协议错误。 */ }
    }

    private static bool RpcFailed(string body)
    {
        if (body.Length == 0) return false;
        // 老版本客户端可协商 SSE，错误必须检查 JSON-RPC 顶层字段，业务正文也可能含 error 字段。
        var messages = body.TrimStart().StartsWith('{') ? [body] :
            body.Split('\n').Where(x => x.StartsWith("data:", StringComparison.Ordinal)).Select(x => x[5..].Trim());
        foreach (var message in messages)
        {
            try
            {
                using var document = JsonDocument.Parse(message);
                if (document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.TryGetProperty("error", out _)) return true;
            }
            catch (JsonException) { }
        }
        return false;
    }

    private static bool AllowedOrigin(HttpRequest request)
    {
        if (request.Headers["Sec-Fetch-Site"] == "cross-site") return false;
        if (!request.Headers.TryGetValue("Origin", out var origin)) return true;
        return origin.Count == 1 && Uri.TryCreate(origin.ToString(), UriKind.Absolute, out var uri) &&
            Uri.TryCreate(request.Scheme + "://" + request.Host, UriKind.Absolute, out var own) &&
            uri.GetLeftPart(UriPartial.Authority).Equals(own.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);
    }

    private bool IsLimited(string source)
    {
        lock (attempts)
        {
            var now = clock.GetUtcNow().ToUnixTimeSeconds() / 60;
            if (now != minute) { attempts.Clear(); minute = now; }
            return attempts.TryGetValue(source, out var count) ? count >= 60 : attempts.Count >= 4096;
        }
    }

    private void Failed(string source)
    {
        lock (attempts)
            if (attempts.Count < 4096 || attempts.ContainsKey(source)) attempts[source] = attempts.GetValueOrDefault(source) + 1;
    }

    private sealed class LimitedResponse : MemoryStream
    {
        private void Check(int length)
        {
            if (Position + length > 4 * 1024 * 1024) throw new IOException("MCP 响应超过限制。");
        }
        public override void Write(byte[] buffer, int offset, int count) { Check(count); base.Write(buffer, offset, count); }
        public override void Write(ReadOnlySpan<byte> buffer) { Check(buffer.Length); base.Write(buffer); }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        { Check(buffer.Length); return base.WriteAsync(buffer, cancellationToken); }
    }
}
