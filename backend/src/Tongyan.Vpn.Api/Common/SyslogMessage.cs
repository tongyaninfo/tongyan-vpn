using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Common;

internal static class SyslogMessage
{
    private const string Prefix = "tongyan-vpn-";
    private static readonly byte[] Bom = [0xef, 0xbb, 0xbf];

    internal static string Hostname(string machine)
    {
        string safe = new(machine.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '-').ToArray());
        if (safe.Length > 0 && safe.Length <= 255 - Prefix.Length && safe == machine) return Prefix + safe;
        string suffix = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(machine)))[..12];
        return Prefix + safe[..Math.Min(safe.Length, 255 - Prefix.Length - suffix.Length - 1)] + "-" + suffix;
    }

    internal static byte[] Format(SyslogEnvelope item, int limit, out bool truncated)
    {
        var activity = item.Activity;
        if (activity.Severity is < 0 or > 7 || !ValidToken(activity.AppName, 48) || !ValidToken(activity.EventCode, 32))
            throw new InvalidDataException("SYSLOG_EVENT_INVALID");
        string instant = item.OccurredUtc.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);
        byte[] header = Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"<{128 + activity.Severity}>1 {instant} {Hostname(item.MachineName)} {activity.AppName} {item.ProcessId} {activity.EventCode} - "));
        var fields = new SortedDictionary<string,string>(StringComparer.Ordinal);
        if (activity.Fields != null)
            foreach (var pair in activity.Fields) fields[pair.Key] = pair.Value;
        truncated = false;
        while (true)
        {
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(new { eventId = item.EventId, fields, truncated });
            if (header.Length + Bom.Length + json.Length <= limit) return [.. header, .. Bom, .. json];
            if (fields.Count == 0) throw new InvalidDataException("SYSLOG_EVENT_INVALID");
            // 优先移除最长的可选字段，完整保留报头、关联编号和合法 JSON。
            fields.Remove(fields.MaxBy(p => p.Value.Length).Key);
            truncated = true;
        }
    }

    private static bool ValidToken(string value, int max) => value.Length > 0 && value.Length <= max
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
}
