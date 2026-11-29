using System.Text;
using System.Xml.Linq;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Protocol.Tests;

public sealed class WireTests
{
    // 合成向量，按 draft-mavrogiannopoulos-openconnect-04 §2.3 表 1/2 独立构造。
    [Fact]
    public void DpdIncludesEightByteHeaderAndEchoesPayload()
    {
        byte[] request = [0x53, 0x54, 0x46, 1, 0, 3, 3, 0, 9, 10, 11];
        Assert.True(CstpCodec.TryReadHeader(request, 3, out var type, out var length));
        Assert.Equal(CstpFrameType.DpdRequest, type);
        Assert.Equal(3, length);
        byte[] expected = [0x53, 0x54, 0x46, 1, 0, 3, 4, 0, 9, 10, 11];
        Assert.Equal(expected, CstpCodec.Encode(CstpFrameType.DpdResponse, request.AsSpan(8, length)));
    }

    [Theory]
    [InlineData(CstpFrameType.Data, 258)]
    [InlineData(CstpFrameType.DpdResponse, 3)]
    [InlineData(CstpFrameType.KeepAlive, 0)]
    public void EncodingIntoDirtyMemoryWritesOnlyTheCompleteFrame(CstpFrameType type, int length)
    {
        byte[] payload = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        int frameSize = CstpCodec.HeaderSize + length;
        byte[] destination = Enumerable.Repeat((byte)0xaa, frameSize + 2).ToArray();
        CstpCodec.Encode(type, payload, destination.AsSpan(1));
        // 池里已有内容时必须覆盖保留字节，帧区间外的内存仍归调用方所有。
        Assert.Equal(0xaa, destination[0]);
        Assert.Equal(0xaa, destination[^1]);
        Assert.Equal(new byte[] { 0x53, 0x54, 0x46, 1, (byte)(length >> 8), (byte)length, (byte)type, 0 },
            destination[1..9]);
        Assert.Equal(payload, destination[9..^1]);
    }

    [Fact]
    public void EncodingCanMoveAnOverlappingPayloadToMakeRoomForTheHeader()
    {
        byte[] payload = Enumerable.Range(1, 17).Select(i => (byte)i).ToArray();
        byte[] destination = new byte[CstpCodec.HeaderSize + payload.Length];
        payload.CopyTo(destination, 0);
        CstpCodec.Encode(CstpFrameType.Data, destination.AsSpan(0, payload.Length), destination);
        Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, payload), destination);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(8)]
    [InlineData(9)]
    public void LengthIsBigEndianAndBounded(int kind)
    {
        var frame = CstpCodec.Encode((CstpFrameType)kind, new byte[258]);
        Assert.Equal(new byte[] { 1, 2 }, frame[4..6]);
        Assert.True(CstpCodec.TryReadHeader(frame, 258, out var type, out var length));
        Assert.Equal((CstpFrameType)kind, type);
        Assert.Equal(258, length);
        Assert.False(CstpCodec.TryReadHeader(frame, 257, out _, out _));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(3, 2)]
    [InlineData(6, 255)]
    [InlineData(7, 1)]
    [InlineData(5, 1)]
    public void RejectsCorruptHeaderAndInvalidKeepalive(int index, byte value)
    {
        var header = CstpCodec.Encode(CstpFrameType.KeepAlive, []);
        header[index] = value;
        Assert.False(CstpCodec.TryReadHeader(header, 100, out _, out _));
    }

    [Fact]
    public void IncompleteHeaderAndOversizedPayloadAreRejected()
    {
        var header = CstpCodec.Encode(CstpFrameType.KeepAlive, []);
        for (var n = 0; n < header.Length; n++)
            Assert.False(CstpCodec.TryReadHeader(header.AsSpan(0, n), 0, out _, out _));
        Assert.True(CstpCodec.TryReadHeader(header, 0, out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => CstpCodec.Encode(CstpFrameType.Data, new byte[65536]));
    }

    [Fact]
    public void ParsesSyntheticClientFormWithDocumentTypeAndEscapedPassword()
    {
        var input = """
            <!DOCTYPE config-auth SYSTEM "config-auth.dtd">
            <config-auth type="auth-reply"><auth><username>tester</username><password>a&amp;b</password>
            </auth><group-select>ops</group-select></config-auth>
            """;
        Assert.True(AuthXml.TryRead(Encoding.UTF8.GetBytes(input), out var form));
        Assert.Equal(("tester", "a&b", "ops"), (form.Username, form.Password, form.Group));
    }

    [Theory]
    [InlineData("<form/>")]
    [InlineData("<config-auth type='other'/>")]
    [InlineData("<config-auth type='auth-reply'><auth/><auth/></config-auth>")]
    [InlineData("<config-auth type='auth-reply'><auth><password/><password/></auth></config-auth>")]
    [InlineData("<config-auth type='auth-reply'><auth><password><nested/></password></auth></config-auth>")]
    [InlineData("<config-auth type='auth-reply'><group-select>a</group-select><auth><group_list>b</group_list></auth></config-auth>")]
    [InlineData("<config-auth type='init'><group-select>a</group-select><opaque is-for='sg'><tunnel-group>b</tunnel-group><group-alias>c</group-alias></opaque></config-auth>")]
    [InlineData("<config-auth type='auth-reply'><opaque is-for='sg'><tunnel-group>a</tunnel-group><group-alias>b</group-alias></opaque></config-auth>")]
    [InlineData("<config-auth type='auth-reply'><opaque is-for='sg'/><opaque is-for='sg'/></config-auth>")]
    [InlineData("<config-auth type='auth-reply'><group-select>a</group-select><group-select>a</group-select></config-auth>")]
    public void InvalidFormsAreRejected(string xml) =>
        Assert.False(AuthXml.TryRead(Encoding.UTF8.GetBytes(xml), out _));

    [Fact]
    public void SelectedAliasSurvivesAnIndependentAggregateExchange()
    {
        var challenge = XElement.Parse(AuthXml.Challenge("Gateway", ["ops", "team & B", "west"], selectedGroup: "team & B", aggregateV2: true));
        Assert.Equal("2", (string?)challenge.Attribute("aggregate-auth-version"));
        Assert.Equal(new[] { "team & B", "ops", "west" }, challenge.Descendants("option").Select(option => option.Value));
        var chosen = Assert.Single(challenge.Descendants("option"), o => (string?)o.Attribute("selected") == "true");
        Assert.Equal("team & B", chosen.Value);
        var context = challenge.Element("opaque")!;
        Assert.Equal(chosen.Value, context.Element("tunnel-group")?.Value);
        Assert.Equal(chosen.Value, context.Element("group-alias")?.Value);
        // 客户端可仅回传网关的上下文，也可同时提交组选择，不依赖前一个 HTTP 连接。
        var reply = new XElement("config-auth", new XAttribute("type", "auth-reply"), new XAttribute("aggregate-auth-version", "2"), context);
        foreach (var selection in new[] { "", chosen.Value })
        {
            reply.SetElementValue("group-select", selection);
            Assert.True(AuthXml.TryRead(Encoding.UTF8.GetBytes(reply.ToString()), out var result));
            Assert.Equal(chosen.Value, result.Group);
            Assert.True(result.RequestsAggregateV2);
        }
        reply.SetAttributeValue("type", "init");
        reply.SetElementValue("group-select", "ops");
        Assert.True(AuthXml.TryRead(Encoding.UTF8.GetBytes(reply.ToString()), out var changed));
        Assert.Equal("ops", changed.Group);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GroupOptionsUseTheNegotiatedFormDialect(bool aggregate)
    {
        var challenge = XElement.Parse(AuthXml.Challenge("Gateway", ["first", "team & B"], selectedGroup: "team & B", aggregateV2: aggregate));
        var form = challenge.Element("auth")!.Element("form")!;
        Assert.Equal(aggregate ? null : "/auth", (string?)form.Attribute("action"));
        Assert.Equal(aggregate ? null : "post", (string?)form.Attribute("method"));
        string[] fields = aggregate ? ["username", "password", "group_list"] : ["group_list", "username", "password"];
        Assert.Equal(fields, form.Elements().Select(field => (string?)field.Attribute("name")));
        var options = form.Element("select")!.Elements("option").ToArray();
        Assert.Equal(new[] { "team & B", "first" }, options.Select(option => option.Value));
        Assert.All(options, option => Assert.Equal(aggregate ? null : option.Value, (string?)option.Attribute("value")));
    }

    [Theory]
    [InlineData("<group-select>next</group-select><auth><username>member</username><password>test-only</password></auth>")]
    [InlineData("<auth><group_list>next</group_list></auth>")]
    [InlineData("<auth><group-select>next</group-select></auth>")]
    public void ExplicitGroupChangeCanRefreshThePreviousForm(string fields)
    {
        var xml = "<config-auth type='auth-reply' aggregate-auth-version='2'><opaque is-for='sg'>" +
            $"<tunnel-group>previous</tunnel-group><group-alias>previous</group-alias></opaque>{fields}</config-auth>";
        Assert.True(AuthXml.TryRead(Encoding.UTF8.GetBytes(xml), out var form));
        Assert.True(form.IsGroupRefresh);
        Assert.Equal("next", form.Group);
        Assert.Empty(form.Username);
        Assert.Empty(form.Password);
    }

    [Fact]
    public void LimitsInputAndDepth()
    {
        Assert.False(AuthXml.TryRead(new byte[AuthXml.MaxBodyBytes + 1], out _));
        string deep = "<config-auth type='init'>" + string.Concat(Enumerable.Repeat("<x>", 14))
            + string.Concat(Enumerable.Repeat("</x>", 14)) + "</config-auth>";
        Assert.False(AuthXml.TryRead(Encoding.UTF8.GetBytes(deep), out _));
    }

    [Fact]
    public void ResponseFieldsAreXmlEscaped()
    {
        var form = XElement.Parse(AuthXml.Challenge("A & B", ["<ops>"]));
        Assert.Equal("A & B", form.Descendants("title").Single().Value);
        Assert.Equal("<ops>", form.Descendants("option").Single().Value);
        Assert.Equal("proof", XElement.Parse(AuthXml.Complete("abc", "proof")).Element("session-token")?.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" \t\r\n ")]
    public void EmptyWelcomeBannerPreservesTheOriginalSuccessResponse(string? banner)
    {
        var original = AuthXml.Complete("Gateway", "proof", "17", "fingerprint");
        var response = AuthXml.Complete("Gateway", "proof", "17", "fingerprint", banner, "AnyConnect Windows 5.1.1.42");
        Assert.Equal(original, response);
        Assert.Empty(XElement.Parse(response).Descendants("banner"));
    }

    [Theory]
    [InlineData("AnyConnect Windows 5.1.1.42", "欢迎 &amp; &lt;b&gt;<BR>第二行")]
    [InlineData("Cisco AnyConnect VPN Agent for Windows", "欢迎 &amp; &lt;b&gt;<BR>第二行")]
    [InlineData("Open AnyConnect VPN Agent", "欢迎 & <b>\n第二行")]
    [InlineData(null, "欢迎 & <b>\n第二行")]
    public void SuccessBannerPreservesPlainTextForTheClientRenderer(string? userAgent, string expected)
    {
        // 按 Cisco 公开的认证完成报文与组策略换行约定构造，报文和字幕均为合成样本。
        var response = AuthXml.Complete("Gateway", "proof", null, null, "欢迎 & <b>\r\n第二行", userAgent);
        var success = XElement.Parse(response).Element("auth")!;
        Assert.Equal("success", (string?)success.Attribute("id"));
        var banner = Assert.Single(success.Elements("banner"));
        Assert.False(banner.HasElements);
        Assert.Equal(expected, banner.Value);
    }
}
