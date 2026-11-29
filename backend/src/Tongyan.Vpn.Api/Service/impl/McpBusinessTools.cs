using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Schema;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed record McpBusinessTool(string Name, string Group, string Title, string Description, bool Write, JsonElement InputSchema)
{
    public string? RequiresScope { get; init; }
}

/// <summary>同一项注册同时提供权限叶子、模型可见合同和业务处理。外部请求始终使用精确匹配。</summary>
internal static partial class McpBusinessTools
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false
    };
    private sealed record Registration(McpBusinessTool Tool, Func<Call, JsonObject, Task<object?>> Execute);
    private static readonly IReadOnlyDictionary<string, Registration> Registry =
        AccountTools().Concat(NetworkTools()).Concat(SystemTools()).Concat(FileTools())
            .ToDictionary(item => item.Tool.Name, StringComparer.Ordinal);
    internal static IReadOnlyList<McpBusinessTool> Catalog { get; } = Registry.Values.Select(r => r.Tool).ToArray();

    private sealed record Call(string Name, HttpContext Http, CancellationToken Token)
    {
        internal T Service<T>() where T : notnull => Http.RequestServices.GetRequiredService<T>();
        internal VpnStore Store => Service<VpnStore>();
        internal string Actor => ContextValue("Actor");
        internal string Credential => ContextValue("Credential");
        internal string KeyId => ContextValue("KeyId");
        internal ManagementListenerSettings ManagementListener => Service<ManagementListenerSettings>();
        private string ContextValue(string suffix) => Http.Items[nameof(McpBusinessTools) + "." + suffix] as string
            ?? throw new StoreFault(403, "MCP_SCOPE_DENIED", "缺少已验证的 MCP 调用身份。");
    }
    private sealed record Empty;
    private sealed record Pagination(int Page = 1, int PageSize = 50);
    private sealed record ById(string Id);
    private sealed record Removal(string Id, int Revision, bool Confirmed);
    private sealed record Toggle(string Id, int Revision, bool Enabled);
    private static void Confirm(bool confirmed)
    {
        if (!confirmed) throw StoreFault.Invalid("此操作须明确确认。");
    }
    private static Registration Tool<T>(string name, string group, string title, bool write, Func<Call, T, object?> execute,
        string? description = null) where T : class =>
        AsyncTool<T>(name, group, title, write, (c, a) => Task.FromResult(execute(c, a)), description);

    private static Registration AsyncTool<T>(string name, string group, string title, bool write,
        Func<Call, T, Task<object?>> execute, string? description = null) where T : class
    {
        var schema = Json.GetJsonSchemaAsNode(typeof(T),
            new JsonSchemaExporterOptions { TreatNullObliviousAsNonNullable = true }).AsObject();
        schema["type"] = "object";
        schema["additionalProperties"] = false;
        var properties = schema["properties"]?.AsObject();
        if (properties == null) schema["properties"] = properties = new();
        properties["expectedInstanceId"] = new JsonObject { ["type"] = "string", ["description"] = "注册时核对的 VPN 实例 ID" };
        if (name != "vpn_instance_identity")
        {
            var required = schema["required"]?.AsArray();
            if (required == null) schema["required"] = required = [];
            required.Add("expectedInstanceId");
            if (write)
            {
                properties["operationId"] = new JsonObject { ["type"] = "string", ["format"] = "uuid",
                    ["description"] = "每次独立写入生成一个 UUID；同一写入重试复用该 UUID。分块上传的每个阶段和每块各用一个 UUID。" };
                required.Add("operationId");
            }
        }
        var tool = new McpBusinessTool(name, group, title, description ?? title, write, JsonSerializer.SerializeToElement(schema));
        return new(tool, (call, arguments) =>
        {
            T input;
            try { input = arguments.Deserialize<T>(Json) ?? throw new JsonException(); }
            catch (JsonException) { throw StoreFault.Invalid("参数、字段或值类型与该工具的输入合同不符。"); }
            return execute(call, input);
        });
    }

    internal static Task<object?> InvokeAsync(string name, JsonElement arguments, HttpContext context, CancellationToken cancellationToken)
    {
        if (!Registry.TryGetValue(name, out var registration))
            throw new StoreFault(404, "MCP_TOOL_UNKNOWN", "工具不存在。");
        if (arguments.ValueKind != JsonValueKind.Object) throw StoreFault.Invalid("工具参数必须为对象。");
        // 不经字典重写用户字段，先拒绝重复名称，以免行使权限的值与审计所见不一致。
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in arguments.EnumerateObject())
            if (!names.Add(field.Name)) throw StoreFault.Invalid("输入包含重复字段。");
        var body = JsonObject.Create(arguments)!;
        body.Remove("expectedInstanceId"); // 协议入口在建立事务身份时已校验。
        if (registration.Tool.Write) body.Remove("operationId");
        return registration.Execute(new(name, context, cancellationToken), body);
    }
}
