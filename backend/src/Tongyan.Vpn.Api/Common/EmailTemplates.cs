using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Common;

internal sealed record EmailContent(string Subject, string Html, string PlainText)
{
    public override string ToString() => nameof(EmailContent);
}

internal static partial class EmailTemplates
{
    private sealed record Template(string Title, string Intro, string PlainIntro);
    private static readonly string Layout = Resource("layout");
    private static readonly string DownloadSection = Resource("client-downloads");
    private const string IosGuide = "请在 App Store 搜索“Cisco Secure Client”并下载。";
    private static readonly IReadOnlyDictionary<string, Template> Templates = new Dictionary<string, Template>
    {
        ["loginSuccess"] = Load("登录成功通知", "login-success"),
        ["loginFailure"] = Load("登录失败通知", "login-failed"),
        ["lock"] = Load("认证封禁通知", "locked"),
        ["unlock"] = Load("认证解封通知", "unlocked"),
        ["test"] = Load("测试邮件", "test"),
        ["userCreated"] = Load("账号创建通知", "user-created"),
        ["userUpdated"] = Load("账号变更通知", "user-updated")
    };
    private static readonly TimeZoneInfo Shanghai = TimeZoneInfo.FindSystemTimeZoneById("Asia/Shanghai");

    private static string Resource(string name)
    {
        using var stream = typeof(EmailTemplates).Assembly.GetManifestResourceStream(
            $"Tongyan.Vpn.Api.Resources.Email.{name}.html") ?? throw new InvalidDataException("邮件模板缺失。");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd().Trim();
    }

    private static Template Load(string title, string file)
    {
        var intro = Resource(file);
        return new(title, intro, XElement.Parse(intro).Value);
    }

    private static string Time(DateTimeOffset utc) =>
        TimeZoneInfo.ConvertTime(utc, Shanghai).ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture);

    [GeneratedRegex(@"\{\{([a-z]+)\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex Placeholders();

    internal static EmailContent Render(EmailMessageDetail message, string? newPassword = null)
    {
        var row = message.Record;
        var context = message.Context;
        var template = Templates[row.Kind];
        var title = row.Kind == "loginFailure" && context.IsSummary ? "登录失败汇总" : template.Title;
        var subjectTitle = context.GetVpnLoginTitle(row.Kind) ?? title;
        var subject = string.IsNullOrWhiteSpace(message.SubjectPrefix) ? subjectTitle : message.SubjectPrefix + " " + subjectTitle;
        var fields = new List<(string Label, string Value)> { (context.IsSummary ? "首次发生" : "发生时间", Time(row.OccurredUtc)) };
        if (context.LastOccurredUtc is { } last && context.IsSummary) fields.Add(("最后发生", Time(last)));
        if (row.Kind is "loginSuccess" or "loginFailure" && context.Entry is "vpn" or "admin")
            fields.Add(("接入入口", context.Entry == "vpn" ? "VPN 客户端" : "管理台"));
        if (context.Scope is "account" or "source") fields.Add(("锁定范围", context.Scope == "account" ? "账号" : "来源 IP"));
        if (!string.IsNullOrEmpty(context.Username)) fields.Add(("账号", context.Username));
        else if ((row.Kind == "loginFailure" && !context.IsSummary) || context.Scope == "account")
            fields.Add(("账号", "未知账号"));
        if (!string.IsNullOrEmpty(context.SourceIp)) fields.Add(("来源 IP", context.SourceIp));
        if (row.Kind == "loginFailure") fields.Add(("失败次数", row.Count.ToString(CultureInfo.InvariantCulture)));
        if (context.ExpiresUtc is { } expires) fields.Add(("锁定到期", Time(expires)));
        bool userMail = row.Kind is "userCreated" or "userUpdated";
        if (userMail)
        {
            fields.Add(("VPN 接入地址", context.ClientAddress ?? "接入主机尚未配置，请向管理员索取地址。"));
            fields.Add(("开通用户组", context.GroupNames is { Length: > 0 } groups ? string.Join("、", groups) : "暂无可用组"));
            if (context.UserEnabled is bool enabled) fields.Add(("账号状态", enabled ? "已启用" : "已停用"));
            fields.Add(("登录密码", context.IncludesNewPassword ? newPassword ?? "已隐藏（仅发送至用户邮箱）" : "原密码不变"));
        }
        if (context.Changes.Length > 0) fields.Add(("变更项目", string.Join("、", context.Changes)));

        var rows = new StringBuilder();
        foreach (var (label, value) in fields)
        {
            rows.Append($"""
                <tr>
                  <th scope="row" align="left" valign="top" width="100" style="padding:9px 10px;border-bottom:1px solid #D9E2EE;background-color:#F5F7FB;color:#42536C;font-weight:normal">{WebUtility.HtmlEncode(label)}</th>
                  <td valign="top" style="padding:9px 10px;border-bottom:1px solid #D9E2EE;color:#26364C;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word">{WebUtility.HtmlEncode(value)}</td>
                </tr>
                """);
        }
        var downloads = RenderDownloads(userMail ? context.ClientDownloads : null);
        // 一次替换固定模板占位符。用户提供的字段经过 HTML 转义，且不参与第二轮模板解析。
        var html = Placeholders().Replace(Layout, m => m.Groups[1].Value switch
        {
            "subject" => WebUtility.HtmlEncode(subject), "title" => WebUtility.HtmlEncode(title),
            "intro" => template.Intro, "rows" => rows.ToString(), "downloads" => downloads.Html,
            "id" => WebUtility.HtmlEncode(row.Id), _ => throw new InvalidDataException("邮件模板字段无效。")
        });
        var text = string.Join("\n", fields.Select(f => $"{f.Label}：{f.Value}"));
        return new(subject, html, $"{title}\n\n{template.PlainIntro}\n\n{text}{downloads.Text}\n\n通研技术 · 邮件通知\n记录编号 {row.Id}");
    }

    private static (string Html, string Text) RenderDownloads(ClientDownloadItem[]? snapshot)
    {
        // 旧队列记录没有清单。新清单为空时仍显示 iOS 指引。
        if (snapshot == null) return ("", "");
        var rows = new StringBuilder();
        var plain = new StringBuilder("\n\n客户端下载\n");
        foreach (var item in snapshot)
        {
            if (!item.Enabled || !ClientDownloadItem.IsValidUrl(item.Url)) continue;
            var platform = item.PlatformLabel();
            // HTML 以文件名作链接，纯文本保留完整地址，便于从文本邮件复制。
            rows.Append($"""
                <tr>
                  <th scope="row" align="left" valign="top" style="padding:9px 10px;border-top:1px solid #D9E2EE">{WebUtility.HtmlEncode(platform)}</th>
                  <td valign="top" style="padding:9px 10px;border-top:1px solid #D9E2EE;overflow-wrap:anywhere;word-break:break-word"><a href="{WebUtility.HtmlEncode(item.Url)}" style="color:#013187;text-decoration:underline">{WebUtility.HtmlEncode(item.FileName)}</a></td>
                </tr>
                """);
            plain.Append(platform).Append(" · ").Append(item.FileName).Append('：').Append(item.Url).Append('\n');
        }
        string section = Placeholders().Replace(DownloadSection, m => m.Groups[1].Value switch
        {
            "rows" => rows.ToString(), "ios" => WebUtility.HtmlEncode(IosGuide),
            _ => throw new InvalidDataException("邮件下载模板字段无效。")
        });
        return (section, plain.Append("iOS 用户").Append(IosGuide).ToString());
    }
}
