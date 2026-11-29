using System.Net;
using System.Text.Json.Nodes;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 专表的空闲 ownership 链保存所属 TUN 和自建路由清单。外部链、规则、集合均不接管。
internal sealed class ManagedNftTable
{
    internal const string Name = "tongyan_vpn";
    private const string Owner = "tongyan-vpn:v1:";
    private const string Manifest = "ownership";
    private const string Postrouting = "postrouting";
    private const string FromTun = "from_tun";
    internal long Handle { get; private init; }
    internal HashSet<string> Routes { get; } = new(StringComparer.Ordinal);
    private List<JsonObject> Objects { get; } = [];

    internal static ManagedNftTable Desired(string tun, IEnumerable<string> routes, ManagedNatRule[] rules)
    {
        var result = new ManagedNftTable();
        result.Add("table", new() { ["family"] = "ip", ["name"] = Name });
        result.Add("chain", Chain(Manifest));
        result.Rule(Manifest, Owner + tun, Verdict("return"));
        foreach (string pool in routes.Order(StringComparer.Ordinal))
        {
            result.Routes.Add(pool);
            result.Rule(Manifest, Owner + "route:" + pool, Verdict("return"));
        }

        var nat = Chain(Postrouting);
        nat["type"] = "nat";
        nat["hook"] = "postrouting";
        nat["prio"] = 99;
        nat["policy"] = "accept";
        result.Add("chain", nat);
        result.Add("chain", Chain(FromTun));
        // 本机生成的包没有入接口。必须先正向匹配项目 TUN，再按内核已选出口做源转换。
        result.Rule(Postrouting, Owner + "nat", Match("==", Meta("iifname"), tun),
            Match("!=", Meta("oifname"), tun), Match("!=", Meta("oifname"), "lo"),
            new JsonObject { ["jump"] = new JsonObject { ["target"] = FromTun } });
        foreach (var rule in rules)
        {
            bool all = rule.Destinations.Contains("0.0.0.0/0", StringComparer.Ordinal);
            if (all) result.Rule(FromTun, Owner + "nat", Address("saddr", rule.Source), Verdict("masquerade"));
            else
            {
                foreach (string destination in rule.Destinations.Distinct(StringComparer.Ordinal))
                    result.Rule(FromTun, Owner + "nat", Address("saddr", rule.Source), Address("daddr", destination), Verdict("masquerade"));
                // 首次匹配的源决定授权边界；旧会话 /32 即使没有目的也不能落入新策略的整池规则。
                result.Rule(FromTun, Owner + "nat", Address("saddr", rule.Source), Verdict("return"));
            }
        }
        return result;
    }

    private static JsonObject Chain(string name) => new() { ["family"] = "ip", ["table"] = Name, ["name"] = name };
    private static JsonObject Verdict(string action) => new() { [action] = null };
    private static JsonObject Meta(string key) => new() { ["meta"] = new JsonObject { ["key"] = key } };
    private static JsonObject Match(string op, JsonObject left, JsonNode? right) =>
        new() { ["match"] = new JsonObject { ["op"] = op, ["left"] = left, ["right"] = right } };
    private static JsonObject Address(string field, string cidr)
    {
        var n = IPNetwork.Parse(cidr);
        JsonNode right = n.PrefixLength == 32 ? JsonValue.Create(n.BaseAddress.ToString())! :
            new JsonObject { ["prefix"] = new JsonObject { ["addr"] = n.BaseAddress.ToString(), ["len"] = n.PrefixLength } };
        return Match("==", new() { ["payload"] = new JsonObject { ["protocol"] = "ip", ["field"] = field } }, right);
    }

    private void Add(string kind, JsonObject body) => Objects.Add(new() { [kind] = body });
    private void Rule(string chain, string comment, params JsonNode[] statements) =>
        Add("rule", new() { ["family"] = "ip", ["table"] = Name, ["chain"] = chain,
            ["expr"] = new JsonArray(statements), ["comment"] = comment });

    internal static bool Listed(JsonArray items) => items.Any(e =>
        e?["table"]?["family"]?.ToString() == "ip" && e["table"]?["name"]?.ToString() == Name);

    internal static ManagedNftTable Read(JsonArray items, string tun)
    {
        static ManagedNetworkException Conflict() => new("network-table-conflict");
        var header = items.Select(e => e?["table"]).SingleOrDefault(t => t != null);
        if (header?["name"]?.ToString() != Name || header["family"]?.ToString() != "ip" ||
            !long.TryParse(header["handle"]?.ToString(), out long handle) || handle <= 0)
            throw Conflict();
        var result = new ManagedNftTable { Handle = handle };
        bool marked = false;
        foreach (var item in items)
        {
            var entry = item!.AsObject().Single();
            string kind = entry.Key;
            if (kind == "metainfo") continue;
            var obj = entry.Value!.DeepClone().AsObject();
            obj.Remove("handle");
            if (kind == "chain" && (obj["name"]?.ToString() is not (Manifest or Postrouting or FromTun))) throw Conflict();
            if (kind == "rule")
            {
                string? chain = (string?)obj["chain"], comment = (string?)obj["comment"];
                if (chain == Manifest && comment == Owner + tun && !marked) marked = true;
                else if (chain == Manifest && comment?.StartsWith(Owner + "route:", StringComparison.Ordinal) == true)
                {
                    string pool = comment[(Owner.Length + "route:".Length)..];
                    if (!LinuxManagedNetwork.Cidr(pool, allowDefault: false) || !result.Routes.Add(pool)) throw Conflict();
                }
                else if (chain is not (Postrouting or FromTun) || comment != Owner + "nat") throw Conflict();
                // 不同 nft 版本在无 NAT 参数时分别输出空对象或 null，语义相同。
                foreach (var expr in obj["expr"]!.AsArray())
                    if (expr?["masquerade"] is JsonObject { Count: 0 }) expr["masquerade"] = null;
            }
            if (kind is not ("table" or "chain" or "rule")) throw Conflict();
            if (kind != "table" && (obj["family"]?.ToString() != "ip" || obj["table"]?.ToString() != Name)) throw Conflict();
            result.Add(kind, obj);
        }
        if (!marked) throw Conflict();
        return result;
    }

    // 单独比较链定义及各链真正的匹配表达式、执行顺序；忽略内核分配的 handle 和输出对象排列差异。
    internal bool SameAs(ManagedNftTable other)
    {
        if (Objects.Count != other.Objects.Count) return false;
        return Part("table", null).SequenceEqual(other.Part("table", null), EqualityComparer<JsonNode>.Create(JsonNode.DeepEquals)) &&
            new[] { Manifest, Postrouting, FromTun }.All(chain =>
                Part("chain", chain).SequenceEqual(other.Part("chain", chain), EqualityComparer<JsonNode>.Create(JsonNode.DeepEquals)) &&
                Part("rule", chain).SequenceEqual(other.Part("rule", chain), EqualityComparer<JsonNode>.Create(JsonNode.DeepEquals)));
    }

    private IEnumerable<JsonNode> Part(string kind, string? chain) =>
        Objects.Select(o => o[kind]).OfType<JsonNode>()
            .Where(o => chain == null || (string?)o[kind == "rule" ? "chain" : "name"] == chain);

    // 删除使用读到的句柄，之后必须独占创建。检查后若同名表遭到替换，整批事务失败。
    internal static string Batch(ManagedNftTable? previous, ManagedNftTable? next)
    {
        var commands = new JsonArray();
        if (previous != null)
            commands.Add(new JsonObject { ["delete"] = new JsonObject { ["table"] = new JsonObject {
                ["family"] = "ip", ["handle"] = previous.Handle } } });
        if (next != null)
            foreach (var item in next.Objects)
                commands.Add(new JsonObject { [item.ContainsKey("table") ? "create" : "add"] = item.DeepClone() });
        return new JsonObject { ["nftables"] = commands }.ToJsonString();
    }
}
