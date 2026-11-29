using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Common;

internal static class VpnLandingPage
{
    private static readonly string BrandLogo = "data:image/png;base64," + Convert.ToBase64String(Resource("BrandLogo.png"));
    private static readonly string PageStyle = Encoding.UTF8.GetString(Resource("ClientDownloads.css"));
    private static readonly string ClientScript = Encoding.UTF8.GetString(Resource("ClientDownloads.js")).ReplaceLineEndings("\n");
    private static readonly string ScriptHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(ClientScript)));
    private const string IosGuidePath = "/assets/ios-app-store-guide.png";
    private const string PortalPath = "/assets/download-portal.webp";
    private const string FaviconPath = "/assets/brand/tyinfo-logo-transparent.png";
    private static readonly Lazy<byte[]> IosGuide = new(() => Resource("IosGuide.png"));
    private static readonly Lazy<byte[]> PortalImage = new(() => Resource("DownloadPortal.webp"));
    private static readonly Lazy<byte[]> Favicon = new(() => Resource("BrandFavicon.png"));
    private static readonly Lazy<byte[]> DefaultFavicon = new(() => Resource("BrandFavicon.ico"));
    internal static readonly string Headers =
        $"Content-Security-Policy: default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'sha256-{ScriptHash}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n" +
        "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n";

    // 随数据面发布的静态资源不依赖工作目录；图片在实际请求时才读取。
    private static byte[] Resource(string name)
    {
        using var stream = typeof(VpnLandingPage).Assembly.GetManifestResourceStream("Tongyan.Vpn.Daemon." + name)
            ?? throw new InvalidOperationException("缺少 VPN 首页资源。");
        byte[] bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        return bytes;
    }

    // 公开资源路径只匹配随程序集分发的文件；请求路径不参与宿主文件查找。
    internal static (byte[] Bytes, string ContentType)? GetImage(string path) => path switch
    {
        FaviconPath => (Favicon.Value, "image/png"),
        "/favicon.ico" => (DefaultFavicon.Value, "image/x-icon"),
        PortalPath => (PortalImage.Value, "image/webp"),
        IosGuidePath => (IosGuide.Value, "image/png"),
        _ => null
    };

    private static string PlatformButton(string key, string label, string shape) => $"""
        <button type="button" data-platform="{key}" aria-pressed="false" aria-controls="primary">
          <span class="platform-icon"><svg viewBox="0 0 24 24" aria-hidden="true">{shape}</svg></span>
          {label}
        </button>
        """;

    internal static string Render(string title, ClientDownloadSettings downloads)
    {
        // 同一份已启用清单用于无脚本下载和浏览器自动选版。外部配置只进入经转义的文本或属性。
        string heading = WebUtility.HtmlEncode(title);
        // 主标题中只给产品名分色，保留管理员设置的文字与间距；标签页继续使用纯文本。
        string headingHtml = Regex.Replace(heading, @"通研(\s*)VPN(?![A-Za-z0-9_])",
            """<span class="product-brand">通研$1<span class="product-acronym">VPN</span></span>""");
        var files = new StringBuilder();
        var systems = new HashSet<string>();
        foreach (var entry in downloads.Items.Where(x => x.Enabled && ClientDownloadItem.IsValidUrl(x.Url)))
        {
            systems.Add(entry.Os);
            string label = WebUtility.HtmlEncode(entry.PlatformLabel());
            string os = WebUtility.HtmlEncode(entry.Os);
            string arch = WebUtility.HtmlEncode(entry.Architecture);
            string url = WebUtility.HtmlEncode(entry.Url);
            string name = WebUtility.HtmlEncode(entry.FileName);
            files.Append($"""
                <tr data-os="{os}" data-arch="{arch}">
                  <th scope="row">{label}</th>
                  <td><a class="file-name" href="{url}" rel="noreferrer">{name}</a></td>
                </tr>
                """);
        }

        var platforms = new StringBuilder();
        if (systems.Contains("windows"))
            platforms.Append(PlatformButton("windows", "Windows", """<path fill="currentColor" d="M2 4.4 10.2 3.3v8H2zm9.8-1.3L22 1.7v9.6H11.8zM2 12.8h8.2v8L2 19.7zm9.8 0H22v9.6L11.8 21z"/>"""));
        if (systems.Contains("macos"))
            platforms.Append(PlatformButton("macos", "macOS", """<g stroke="currentColor" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round"><rect x="2.3" y="2.3" width="19.4" height="19.4" rx="4"/><path d="M12.6 2.8c-1.5 3.3-2.3 6.4-2.5 10h2.6l.6 8.8M6.9 8v1.6M17.4 8v1.6M6 14.7c2.8 3.2 8.8 3.4 12 .3"/></g>"""));
        if (systems.Contains("linux"))
            platforms.Append(PlatformButton("linux", "Linux", """<g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="1.8" y="3" width="20.4" height="18" rx="3.5"/><path d="m6 8 4 4-4 4m7 .2h4"/></g>"""));
        if (systems.Contains("android"))
            platforms.Append(PlatformButton("android", "Android", """<g fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="m6.7 6.7-2-3M17.3 6.7l2-3"/></g><path fill="currentColor" fill-rule="evenodd" d="M1 17.5a11 11 0 0 1 22 0v1H1zm6.4-2.8a1.1 1.1 0 1 0 0-2.2 1.1 1.1 0 0 0 0 2.2zm9.2 0a1.1 1.1 0 1 0 0-2.2 1.1 1.1 0 0 0 0 2.2z"/>"""));
        platforms.Append(PlatformButton("ios", "iOS / iPadOS", """<g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="5.4" y="1.2" width="13.2" height="21.6" rx="3.3"/><path d="M10.5 4h3m-4 15.9h5"/></g>"""));
        string downloadList = files.Length == 0 ? "<p>当前未提供可直接下载的安装包。</p>" : $"""
            <table id="client-list" aria-labelledby="files-title">
              <thead><tr><th scope="col">适用平台</th><th scope="col">下载安装包</th></tr></thead>
              <tbody>{files}</tbody>
            </table>
            """;

        return $$"""
            <!doctype html>
            <html lang="zh-CN">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <meta name="color-scheme" content="light dark">
              <title>{{heading}}</title>
              <link rel="icon" href="{{FaviconPath}}" type="image/png">
              <style>{{PageStyle}}</style>
            </head>
            <body>
              <header>
                <div class="topbar">
                  <div class="brand"><img class="brand-logo" width="300" height="100" src="{{BrandLogo}}" alt="通研技术"><span>下载中心</span></div>
                  <details class="help">
                    <summary><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.2a2.6 2.6 0 1 1 4.3 2c-1 .7-1.8 1.1-1.8 2.8m0 3h.01"/></svg>连接指引</summary>
                    <div class="help-body">
                      <p>安装客户端后，使用管理员提供的 VPN 接入地址连接。</p>
                      <ol><li>打开客户端，输入接入地址。</li><li>选择分配给你的用户组。</li><li>输入账号和密码，完成登录。</li></ol>
                    </div>
                  </details>
                </div>
              </header>
              <main>
                <div class="landing">
                  <section class="hero" aria-labelledby="product-title">
                    <div class="art" aria-hidden="true"><img src="{{PortalPath}}" alt="" width="1000" height="500"></div>
                    <h1 id="product-title">{{headingHtml}}</h1>
                    <p class="intro">通过加密隧道，访问你的内部网络。</p>
                    <div id="primary" hidden>
                      <fieldset id="version-field" hidden>
                        <legend>处理器架构</legend>
                        <div id="version-options"></div>
                      </fieldset>
                      <a id="primary-action" rel="noreferrer">
                        <svg viewBox="0 0 24 24" aria-hidden="true">
                          <g class="download-mark"><path d="M12 3v12m-5-5 5 5 5-5M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/></g>
                          <g class="choice-mark"><path d="M4.5 7.5h15M4.5 12h11M4.5 16.5h7"/></g>
                        </svg><span id="primary-label"></span>
                      </a>
                      <p id="primary-note" aria-live="polite"></p>
                    </div>
                  </section>
                  <section id="platforms" hidden aria-labelledby="platforms-title">
                    <h2 id="platforms-title">选择系统</h2>
                    <div class="platform-row">{{platforms}}</div>
                  </section>
                  <section id="fallback" aria-labelledby="files-title">
                    <h2 id="files-title">客户端下载</h2>
                    {{downloadList}}
                  </section>
                </div>
                <section id="client-ios" aria-label="iOS / iPadOS 安装指引">
                  <details id="ios-guide"><summary>查看 App Store 搜索示例</summary>
                    <p>在 App Store 搜索「Cisco Secure Client」，确认开发者为 Cisco 后下载。</p>
                    <img hidden width="1129" height="1393" data-src="{{IosGuidePath}}" alt="App Store 搜索结果中的 Cisco Secure Client，开发者为 Cisco">
                    <noscript><a href="{{IosGuidePath}}">查看截图</a></noscript>
                  </details>
                </section>
              </main>
              <script>{{ClientScript}}</script>
            </body>
            </html>
            """;
    }
}
