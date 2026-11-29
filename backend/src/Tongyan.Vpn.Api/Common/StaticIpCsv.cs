using System.Text;
using System.Text.RegularExpressions;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Common;

internal static partial class StaticIpCsv
{
    internal const int MaxBytes = 4 * 1024 * 1024;
    private const string Header = "username,group,ip";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    // 账号和组名都不允许换行。一行对应一条记录，也使错误行号与表格行号一致。
    private const string Field = "(\"(?:[^\"]|\"\")*\"|[^\",]*)";
    [GeneratedRegex("^" + Field + "," + Field + "," + Field + "$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex RowPattern();

    internal static StoreFault TooLarge() => new(413, "CSV_TOO_LARGE", "CSV 文件不能超过 4 MiB。");

    internal static async Task<List<StaticIpImportRow>> ReadAsync(Stream input, CancellationToken cancel)
    {
        using var bytes = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int read;
        while ((read = await input.ReadAsync(buffer, cancel)) > 0)
        {
            if (bytes.Length + read > MaxBytes) throw TooLarge();
            bytes.Write(buffer, 0, read);
        }

        string csv;
        try { csv = Utf8.GetString(bytes.GetBuffer(), 0, checked((int)bytes.Length)); }
        catch (DecoderFallbackException) { throw StoreFault.Invalid("请使用 UTF-8 编码的 CSV 文件。"); }
        using var reader = new StringReader(csv);
        if (reader.ReadLine()?.TrimStart('\uFEFF') is not { } first ||
            !Parse(first, 1).SequenceEqual(["username", "group", "ip"], StringComparer.OrdinalIgnoreCase))
            throw StoreFault.Invalid("CSV 第 1 行应为 username,group,ip。");

        var rows = new List<StaticIpImportRow>();
        int line = 1;
        while (reader.ReadLine() is { } record)
        {
            line++;
            if (string.IsNullOrWhiteSpace(record)) continue;
            if (rows.Count >= VpnStore.StaticIpTransferLimit)
                throw StoreFault.Invalid($"一次最多导入 {VpnStore.StaticIpTransferLimit} 条静态 IP 配置。");
            var fields = Parse(record, line);
            rows.Add(new(line, Unprotect(fields[0]), Unprotect(fields[1]), fields[2]));
        }
        if (rows.Count == 0) throw StoreFault.Invalid("CSV 需要至少一条静态 IP 配置。");
        return rows;
    }

    private static string[] Parse(string record, int line)
    {
        var match = record.Length <= 512 ? RowPattern().Match(record) : Match.Empty;
        if (!match.Success) throw StoreFault.Invalid($"CSV 第 {line} 行格式无效，需要账号、用户组和 IPv4 三列。");
        return match.Groups.Values.Skip(1).Select(g =>
        {
            string value = g.Value;
            return value.StartsWith('"') ? value[1..^1].Replace("\"\"", "\"") : value;
        }).ToArray();
    }

    // 为表格软件转义公式起始字符。以单引号开头的合法组名也编码，使文件可无损回导。
    private static bool PrefixQuote(char first) => first is '\'' or '=' or '+' or '-' or '@' or '＝' or '＋' or '－' or '＠';
    private static string Unprotect(string value) =>
        value.Length >= 2 && value[0] == '\'' && PrefixQuote(value[1]) ? value[1..] : value;

    private static string CsvName(string name)
    {
        var value = name.Length > 0 && PrefixQuote(name[0]) ? "'" + name : name;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }

    internal static byte[] Write(IReadOnlyList<StaticIpInfo> rows)
    {
        var csv = new StringBuilder("\uFEFF").Append(Header).Append("\r\n");
        foreach (var row in rows)
            csv.Append(CsvName(row.Username)).Append(',').Append(CsvName(row.GroupName))
                .Append(',').Append(row.Address).Append("\r\n");
        return Utf8.GetBytes(csv.ToString());
    }
}
