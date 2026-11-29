using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Net.Http.Headers;
using Tongyan.Vpn.Api.Middleware;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal static class ClientDownloadRoutes
{
    private const int SettingsLimit = 256 * 1024;
    private const long UploadRequestLimit = ClientDownloadSettings.MaxFileBytes + SettingsLimit + 64 * 1024;

    internal static void Map(RouteGroupBuilder routes, VpnStore store)
    {
        var uploadSlots = new SemaphoreSlim(2, 2);
        const string path = "/settings/client-downloads";
        routes.MapGet(path, () => VpnApplication.Ok(store.GetClientDownloads()));
        routes.MapPut(path, async (HttpContext ctx, CancellationToken token) =>
        {
            string actor = AdminBoundary.Actor(ctx).Username, cookie = ctx.Request.Cookies[AdminBoundary.Cookie]!;
            try
            {
                if (ctx.Request.HasJsonContentType())
                {
                    var settings = await ctx.Request.ReadFromJsonAsync<ClientDownloadSettings>(token)
                        ?? throw StoreFault.Invalid("缺少客户端下载配置。");
                    var saved = store.SaveClientDownloads(settings, actor, cookie);
                    if (saved.Revision == settings.Revision) ctx.Items.Remove("auditOperation");
                    return VpnApplication.Ok(saved);
                }
                if (!MediaTypeHeaderValue.TryParse(ctx.Request.ContentType, out var mediaType) ||
                    !mediaType.MediaType.Equals("multipart/form-data", StringComparison.OrdinalIgnoreCase))
                    throw new StoreFault(415, "CONTENT_TYPE_INVALID", "请提交 JSON 配置或文件上传表单。");
                var boundary = HeaderUtilities.RemoveQuotes(mediaType.Boundary).Value;
                if (string.IsNullOrEmpty(boundary) || boundary.Length > 128)
                    throw StoreFault.Invalid("上传表单的分隔符无效。");
                if (!uploadSlots.Wait(0))
                    throw new StoreFault(429, "CLIENT_UPLOAD_BUSY", "已有安装包正在上传，请稍后重试。");
                try
                {
                    // 仅在管理员和 CSRF 校验通过后放宽这个请求的上限，其他管理接口沿用全局限制。
                    if (ctx.Request.ContentLength > UploadRequestLimit) throw FileTooLarge();
                    if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                        limit.MaxRequestBodySize = UploadRequestLimit;
                    return VpnApplication.Ok(await ReadUploadAsync(ctx.Request, boundary, store, actor, cookie, token));
                }
                catch (IOException ex) when (ex is not BadHttpRequestException && !token.IsCancellationRequested)
                { throw StoreFault.Invalid("文件上传未完整接收，请重新选择文件并保存。"); }
                finally { uploadSlots.Release(); }
            }
            catch (JsonException) { throw StoreFault.Invalid("客户端下载配置的 JSON 格式无效。"); }
            catch (InvalidDataException) { throw StoreFault.Invalid("上传表单格式或大小无效。"); }
            catch (BadHttpRequestException ex) when (ex.StatusCode == 413 && !ctx.Request.HasJsonContentType())
            { throw FileTooLarge(); }
        });
    }

    private static async Task<ClientDownloadSettings> ReadUploadAsync(HttpRequest request, string boundary, VpnStore store,
        string actor, string cookie, CancellationToken token)
    {
        var parts = new MultipartReader(boundary, request.Body) { BodyLengthLimit = SettingsLimit };
        var first = await parts.ReadNextSectionAsync(token);
        if (first?.AsFormDataSection()?.Name != "settings")
            throw StoreFault.Invalid("上传表单应先提供 settings 配置。");
        var settings = await JsonSerializer.DeserializeAsync<ClientDownloadSettings>(first.Body, JsonSerializerOptions.Web, token)
            ?? throw StoreFault.Invalid("缺少客户端下载配置。");
        // 安装包边读边写入未发布的私有文件。即使请求未声明长度，也在每次写入前限制真实字节数。
        parts.BodyLengthLimit = null;
        var file = (await parts.ReadNextSectionAsync(token))?.AsFileSection();
        if (file?.Name != "file" || file.FileStream is not { } content)
            throw StoreFault.Invalid("请选择一个安装文件。");
        string name = MatchUploadName(settings, file.FileName);
        return await store.SaveClientDownloadFileAsync(settings, name, WriteFileAsync, actor, cookie, token);

        async Task WriteFileAsync(Stream destination, CancellationToken cancel)
        {
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            int read;
            while ((read = await content.ReadAsync(buffer, cancel)) > 0)
            {
                total += read;
                if (total > ClientDownloadSettings.MaxFileBytes) throw FileTooLarge();
                try { await destination.WriteAsync(buffer.AsMemory(0, read), cancel); }
                catch (IOException) { throw new StoreFault(503, "STORAGE_UNAVAILABLE", "无法写入安装包存储目录。"); }
            }
            if (await parts.ReadNextSectionAsync(cancel) != null)
                throw StoreFault.Invalid("每次保存只允许上传一个安装文件。");
        }
    }

    private static string MatchUploadName(ClientDownloadSettings settings, string headerName)
    {
        // 浏览器按 multipart 规范把双引号写成 %22。只与清单原名比较，不能解码字面的 %2F 等字符。
        if (!headerName.Contains("%22", StringComparison.Ordinal)) return headerName;
        var matches = settings.Items?.Where(item => item is { Local: true, FileName: not null } &&
            (item.FileName == headerName || item.FileName.Replace("\"", "%22", StringComparison.Ordinal) == headerName)).ToArray();
        if (matches is [var only]) return only.FileName;
        // 双引号和字面 %22 可以同时存在。管理台为本次选择的文件留空 url，其余项保留服务端地址。
        if (matches?.Where(item => string.IsNullOrEmpty(item.Url)).ToArray() is [var selected]) return selected.FileName;
        throw StoreFault.Invalid("上传文件名与客户端清单不匹配，请检查本次上传项。");
    }

    private static StoreFault FileTooLarge() => new(413, "CLIENT_FILE_TOO_LARGE", "安装文件不能超过 256 MiB。");
}
