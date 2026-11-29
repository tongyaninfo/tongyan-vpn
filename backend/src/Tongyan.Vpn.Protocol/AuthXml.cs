using System.Net;
using System.Xml;
using System.Xml.Linq;

namespace Tongyan.Vpn.Protocol;

// 禁止由默认 ToString 输出认证材料。
public sealed class AuthForm
{
    public string Type { get; init; } = "";
    public string Username { get; init; } = "";
    public string Password { get; init; } = "";
    public string Group { get; init; } = "";
    public bool IsGroupRefresh { get; init; }
    // HTTP 能力标志和 XML 协商版本须分别读取。
    public bool RequestsAggregateV2 { get; init; }
}

public static class AuthXml
{
    public const int MaxBodyBytes = 16 * 1024;
    private static readonly XmlReaderSettings ReaderSettings = new()
    {
        // 常见客户端声明外部 DTD，但认证表单不需要加载它。
        DtdProcessing = DtdProcessing.Ignore,
        XmlResolver = null,
        MaxCharactersInDocument = MaxBodyBytes
    };

    public static bool TryRead(ReadOnlyMemory<byte> xml, out AuthForm form)
    {
        form = new();
        if (xml.IsEmpty || xml.Length > MaxBodyBytes) return false;
        try
        {
            using var input = new MemoryStream(xml.ToArray(), false);
            using (var depthReader = XmlReader.Create(input, ReaderSettings))
                while (depthReader.Read())
                    if (depthReader.Depth > 12) return false;
            input.Position = 0;
            using var reader = XmlReader.Create(input, ReaderSettings);
            var root = XDocument.Load(reader).Root;
            if (root?.Name != "config-auth") return false;
            var type = (string?)root.Attribute("type");
            if (type is not ("init" or "auth-reply")) return false;

            var serverContexts = root.Elements("opaque").Where(e => (string?)e.Attribute("is-for") == "sg").Take(2).ToArray();
            if (root.Elements("auth").Take(2).Count() > 1 || serverContexts.Length > 1) return false;
            var auth = root.Element("auth");
            var context = serverContexts.FirstOrDefault();
            if (!TryField(auth?.Elements("username"), 128, out var username) ||
                !TryField(auth?.Elements("password"), 1024, out var password) ||
                !TryField(root.Elements("group-select"), 128, out var group) ||
                !TryField(auth?.Elements("group_list"), 128, out var formGroup) ||
                !TryField(auth?.Elements("group-select"), 128, out var authGroup) ||
                !TryField(context?.Elements("tunnel-group"), 128, out var tunnelGroup) ||
                !TryField(context?.Elements("group-alias"), 128, out var alias))
                return false;

            // 客户端显式选择和网关上次返回的 opaque 分属两轮表单，各自内部必须一致。
            var selections = new[] { group, formGroup, authGroup }.Where(s => s.Length > 0).Distinct(StringComparer.Ordinal).ToArray();
            if (selections.Length > 1 || (tunnelGroup.Length > 0 && alias.Length > 0 && tunnelGroup != alias)) return false;
            var selection = selections.FirstOrDefault();
            var previous = tunnelGroup.Length > 0 ? tunnelGroup : alias;
            // 切组可能回传旧上下文和旧表单的口令。重新发出所选组的表单，让用户在同一组上下文中提交凭据。
            bool refresh = type == "init" || (selection != null &&
                ((username.Length == 0 && password.Length == 0) || (previous.Length > 0 && selection != previous)));
            form = new AuthForm
            {
                Type = type, IsGroupRefresh = refresh, Group = selection ?? previous,
                Username = refresh ? "" : username, Password = refresh ? "" : password,
                RequestsAggregateV2 = (string?)root.Attribute("aggregate-auth-version") == "2"
            };
            return true;
        }
        catch (XmlException) { return false; }
    }

    private static bool TryField(IEnumerable<XElement>? elements, int max, out string value)
    {
        var fields = elements?.Take(2).ToArray() ?? [];
        value = "";
        if (fields.Length == 0) return true;
        if (fields.Length > 1 || fields[0].HasElements || fields[0].Value.Length > max) return false;
        value = fields[0].Value;
        return true;
    }

    public static string Challenge(string title, IReadOnlyList<string> groups, string? error = null,
        string? selectedGroup = null, bool aggregateV2 = false)
    {
        var auth = new XElement("auth", new XAttribute("id", "main"), new XElement("title", title));
        if (error != null) auth.Add(new XElement("error", error));
        if (groups.Count == 0)
            return Envelope("auth-request", aggregateV2, auth);

        string selected = selectedGroup != null && groups.Contains(selectedGroup, StringComparer.Ordinal) ? selectedGroup : groups[0];
        // 部分客户端刷新后仍将首项作为当前值。首项、selected 标记和 opaque 必须指向同一组。
        var options = groups.Where(g => g != selected).Prepend(selected).Select(g => new XElement("option",
            aggregateV2 ? null : new XAttribute("value", g), g == selected ? new XAttribute("selected", "true") : null, g));
        var choices = new XElement("select", new XAttribute("name", "group_list"), new XAttribute("label", "Group"), options);
        var username = Input("text", "username", "Username");
        var password = Input("password", "password", "Password");
        // Cisco 聚合表单用 option 文本传递组别名，选组控件跟在口令后；简单表单保留其提交地址与字段格式。
        auth.Add(aggregateV2 ? new XElement("form", username, password, choices) :
            new XElement("form", new XAttribute("action", "/auth"), new XAttribute("method", "post"), choices, username, password));
        // 上下文跨 TLS 连接回传，只标识用户选择；后续授权始终由服务端检查组成员关系。
        var context = aggregateV2 ? new XElement("opaque", new XAttribute("is-for", "sg"),
            new XElement("tunnel-group", selected), new XElement("group-alias", selected)) : null;
        return Envelope("auth-request", aggregateV2, context, auth);
    }

    public static string Complete(string title, string cookie, string? sessionId = null, string? serverCertHash = null) =>
        Complete(title, cookie, sessionId, serverCertHash, null, null);

    public static string Complete(string title, string cookie, string? sessionId, string? serverCertHash,
        string? welcomeBanner, string? userAgent) =>
        Envelope("complete", sessionId != null, sessionId == null ? null : new XElement("session-id", sessionId),
            new XElement("session-token", cookie), new XElement("auth", new XAttribute("id", "success"),
                new XElement("title", title), WelcomeBanner(welcomeBanner, userAgent)),
            // Cisco 客户端在接受票据后还会读取此配置，缺少节点会在发出 CONNECT 前终止登录。
            new XElement("config", new XAttribute("client", "vpn"), new XAttribute("type", "private"),
                serverCertHash == null ? null : new XElement("vpn-base-config", new XElement("server-cert-hash", serverCertHash))));

    private static XElement? WelcomeBanner(string? text, string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        // Cisco 组策略字幕使用部分 HTML。仅服务端生成换行标签，管理员填写的标记仍按纯文字显示。
        // 其他 XML 客户端直接读取文本。User-Agent 只影响排版，组和字幕已由服务端鉴权确定。
        if (userAgent?.StartsWith("AnyConnect ", StringComparison.OrdinalIgnoreCase) == true ||
            userAgent?.StartsWith("Cisco AnyConnect ", StringComparison.OrdinalIgnoreCase) == true)
            text = WebUtility.HtmlEncode(text).ReplaceLineEndings("<BR>");
        return new XElement("banner", text);
    }

    private static XElement Input(string type, string name, string label) => new("input",
        new XAttribute("type", type), new XAttribute("name", name), new XAttribute("label", label));

    private static string Envelope(string type, bool aggregateV2, params XElement?[] children) =>
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + new XElement("config-auth", new XAttribute("client", "vpn"), new XAttribute("type", type),
            aggregateV2 ? new XAttribute("aggregate-auth-version", "2") : null,
            new XElement("version", new XAttribute("who", "sg"), "0.1"), children).ToString(SaveOptions.DisableFormatting);
}
