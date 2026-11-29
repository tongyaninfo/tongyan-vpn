using System.Globalization;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Common;

internal static class QueryValues
{
    private static readonly string[] TimeFormats =
        ["yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", "yyyy-MM-dd'T'HH:mm:sszzz", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz"];

    // 只接收显式带时区的时间，避免浏览器与服务器本地时间改变查询边界。
    internal static DateTimeOffset ParseTime(string? value) =>
        DateTimeOffset.TryParseExact(value, TimeFormats, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var instant)
            ? instant : throw StoreFault.Invalid("请使用带时区的 ISO 8601 时间。");

    internal static bool IsId(string value) => value.Length is > 0 and <= 19 && value[0] != '0' &&
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var id) && id > 0;
}
