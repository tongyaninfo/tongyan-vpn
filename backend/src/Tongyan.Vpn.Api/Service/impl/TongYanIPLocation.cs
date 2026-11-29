using System.Text.Json;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>通研 IP 适配器：总超时覆盖响应体读取，不重试、不跟随重定向。</summary>
internal sealed class TongYanIPLocation(HttpClient client) : IDisposable
{
    private const int MaximumResponseBytes = 64 * 1024;

    public void Dispose() => client.Dispose();

    public Task<IPLocationResult> ResolveAsync(string ip, IPLocationSettings settings, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ip);
        return QueryAsync(ip, settings, cancellationToken);
    }

    public Task<IPLocationResult> ResolveSelfAsync(IPLocationSettings settings, CancellationToken cancellationToken) =>
        QueryAsync(null, settings, cancellationToken);

    private async Task<IPLocationResult> QueryAsync(string? ip, IPLocationSettings settings, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(settings.TimeoutSeconds));
        try
        {
            string source = $"db={Uri.EscapeDataString(settings.Database)}&format=json";
            var uri = new UriBuilder(settings.Protocol, settings.Host, settings.Port, "/")
            {
                Query = ip is null ? source : $"ip={Uri.EscapeDataString(ip)}&{source}"
            }.Uri;
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Accept.ParseAdd("application/json");
            // 自身地址取决于上游实际观察到的请求出口，避免复用代理上另一出口的响应。
            if (ip is null) request.Headers.CacheControl = new() { NoCache = true, NoStore = true };
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > MaximumResponseBytes) return Failed(ip);
            await using var input = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
            using var output = new MemoryStream();
            var buffer = new byte[8192];
            while (true)
            {
                var count = await input.ReadAsync(buffer, deadline.Token).ConfigureAwait(false);
                if (count == 0) break;
                if (output.Length + count > MaximumResponseBytes) return Failed(ip);
                output.Write(buffer, 0, count);
            }
            deadline.Token.ThrowIfCancellationRequested();
            using var document = JsonDocument.Parse(output.GetBuffer().AsMemory(0, (int)output.Length), new JsonDocumentOptions { MaxDepth = 16 });
            return Parse(ip, settings.Database, document.RootElement);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return Failed(ip); }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or InvalidOperationException)
        {
            // 不将服务地址、上游正文或异常内容带回页面或普通业务日志。
            return Failed(ip);
        }
    }

    private static IPLocationResult Parse(string? ip, string database, JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("success", out var success) || success.ValueKind != JsonValueKind.True ||
            !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object ||
            !data.TryGetProperty("sources", out var sources) || sources.ValueKind != JsonValueKind.Array)
            return Failed(ip);

        string returned = Text(data, "ip");
        string resultIp;
        if (ip is null)
        {
            // 自查只接受上游实际返回的公网 IP。内网解析服务看到的本机或内网地址不能当成公网出口。
            if (IPLocationAddress.Classify(returned, out resultIp) is not null) return Failed(ip);
        }
        else
        {
            if (!IPLocationAddress.TryParse(returned, out var returnedIp) ||
                !IPLocationAddress.TryParse(ip, out var requestedIp) || !returnedIp.Equals(requestedIp))
                return Failed(ip);
            resultIp = ip;
        }

        foreach (var source in sources.EnumerateArray())
        {
            if (source.ValueKind != JsonValueKind.Object || !Text(source, "id").Equals(database, StringComparison.OrdinalIgnoreCase)) continue;
            var status = Text(source, "status");
            if (status.Equals("notFound", StringComparison.OrdinalIgnoreCase)) return new(resultIp, "resolved");
            if (!status.Equals("success", StringComparison.OrdinalIgnoreCase)) return Failed(ip);
            if (!source.TryGetProperty("fields", out var fields) || fields.ValueKind != JsonValueKind.Object) return new(resultIp, "resolved");
            var latitude = Coordinate(fields, "latitude");
            var longitude = Coordinate(fields, "longitude");
            var hasCoordinates = IPLocationAddress.HasCoordinates(latitude, longitude);
            var version = Text(source, "version", 128);
            // 坐标必须来自所选数据库的同一条结果，缺一项时不从其它库或地名推测。
            var result = new IPLocationResult(resultIp, "resolved", Country: Text(fields, "country"), Province: Text(fields, "region"),
                City: Text(fields, "city"), District: Text(fields, "district"), Isp: Text(fields, "isp"),
                Latitude: hasCoordinates ? latitude : null, Longitude: hasCoordinates ? longitude : null,
                Source: database, Version: version.Length == 0 || version.Any(char.IsControl) ? null : version);
            var name = string.Join(" · ", new[] { result.Country, result.Province, result.City, result.District, result.Isp }.Where(value => value.Length > 0).Distinct());
            // 无归属地时由管理台根据当前语言显示占位文案。
            return result with { DisplayName = name };
        }
        return Failed(ip);
    }

    private static double? Coordinate(JsonElement fields, string name) =>
        fields.TryGetProperty(name, out var property) && property.ValueKind == JsonValueKind.Number &&
        property.TryGetDouble(out var value) ? value : null;

    private static string Text(JsonElement element, string name, int limit = 256)
    {
        if (!element.TryGetProperty(name, out var property) || property.ValueKind != JsonValueKind.String) return "";
        var text = property.GetString()?.Trim() ?? "";
        return text[..Math.Min(text.Length, limit)];
    }

    private static IPLocationResult Failed(string? ip) => new(ip ?? "", "failed", "归属地解析失败");
}
