using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Net.Http.Headers;
using System.Text;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Models;

internal sealed class TunnelHttpRequest(string method, string target, Dictionary<string, string> headers, byte[] body) : IDisposable
{
    private const int MaxHeaderLine = 4096;
    private const int SecretOffset = MaxHeaderLine + 1;
    private const int SecretHexLength = Dtls12Offer.MasterSecretLength * 2;
    private Dtls12Offer? dtlsOffer;
    private bool sawMaster;
    internal bool HasValidDtlsMasterSecret { get; private set; }
    internal string Method { get; } = method;
    internal string Target { get; } = target;
    internal Dictionary<string, string> Headers { get; } = headers;
    internal byte[] Body { get; } = body;

    // 真实 DTLS 通道导入密钥后负责释放；其他成功、回退和取消路径由请求自己清除。
    internal Dtls12Offer? TakeDtls12Offer() => Interlocked.Exchange(ref dtlsOffer, null);
    public void Dispose() => TakeDtls12Offer()?.Dispose();

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal string? GetSharedFileName()
    {
        if (!Target.StartsWith(ClientDownloadItem.SharePathPrefix, StringComparison.Ordinal)) return null;
        var segment = Target[ClientDownloadItem.SharePathPrefix.Length..];
        int query = segment.IndexOf('?');
        if (query >= 0) segment = segment[..query];
        if (segment.Length == 0 || segment.Contains('#')) return null;

        // 路径段按 UTF-8 解码一次；加号是文件名字符。拒绝损坏的转义和解码后的目录分隔符。
        Span<byte> bytes = stackalloc byte[segment.Length]; // 请求行上限 4096 字节。
        int length = 0;
        for (int i = 0; i < segment.Length;)
        {
            if (segment[i] == '%' && !Uri.IsHexEncoding(segment, i)) return null;
            bytes[length++] = (byte)Uri.HexUnescape(segment, ref i);
        }
        string name;
        try { name = StrictUtf8.GetString(bytes[..length]); }
        catch (DecoderFallbackException) { return null; }
        return ClientDownloadItem.IsValidLocalFileName(name) ? name : null;
    }

    internal bool IsBrowserHomeRequest()
    {
        if (Method != "GET" || (Target != "/" && !Target.StartsWith("/?", StringComparison.Ordinal))) return false;

        // 客户端可能也声明接受 HTML，VPN 专用请求头和客户端标识优先保留 XML 协商。
        var agent = Headers.GetValueOrDefault("User-Agent") ?? "";
        if (agent.Contains("AnyConnect", StringComparison.OrdinalIgnoreCase) ||
            agent.Contains("OpenConnect", StringComparison.OrdinalIgnoreCase) ||
            agent.Contains("Cisco Secure Client", StringComparison.OrdinalIgnoreCase) ||
            Headers.ContainsKey("X-Aggregate-Auth") || Headers.ContainsKey("X-Support-HTTP-Auth") ||
            sawMaster || Headers.Keys.Any(h => h.StartsWith("X-CSTP-", StringComparison.OrdinalIgnoreCase) ||
                h.StartsWith("X-DTLS-", StringComparison.OrdinalIgnoreCase) ||
                h.StartsWith("X-AnyConnect-", StringComparison.OrdinalIgnoreCase)) || WebVpnCookie() != null)
            return false;

        bool navigating = string.Equals(Headers.GetValueOrDefault("Sec-Fetch-Mode"), "navigate", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Headers.GetValueOrDefault("Sec-Fetch-Dest"), "document", StringComparison.OrdinalIgnoreCase);
        if (!Headers.TryGetValue("Accept", out var accept)) return navigating;

        // 浏览器导航可以使用通配符。显式排除 HTML 时继续走原认证处理。
        bool acceptsWildcard = false;
        foreach (var item in accept.Split(','))
        {
            if (!MediaTypeWithQualityHeaderValue.TryParse(item, out var media)) continue;
            bool allowed = (media.Quality ?? 1) > 0;
            if (string.Equals(media.MediaType, "text/html", StringComparison.OrdinalIgnoreCase)) return allowed;
            if (allowed && (media.MediaType == "*/*" || string.Equals(media.MediaType, "text/*", StringComparison.OrdinalIgnoreCase)))
                acceptsWildcard = true;
        }
        return navigating && acceptsWildcard;
    }

    internal static async Task<TunnelHttpRequest> ReadAsync(Stream reader, CancellationToken token,
        Action<string>? readTarget = null)
    {
        const int maxHeader = 16384;
        // 同一租约前部扫描请求行，尾部暂存恰好 96 个十六进制字节，等待其他头到齐。
        // 缓冲区在返回前一次性清除，涵盖截断、超长行、取消及正文异常。
        byte[] buffer = ArrayPool<byte>.Shared.Rent(SecretOffset + SecretHexLength);
        try
        {
            int size = await ReadLineAsync(reader, buffer, MaxHeaderLine, token);
            string[] parts = Encoding.ASCII.GetString(buffer, 0, size).Split(' ');
            if (readTarget != null && parts.Length == 3 && parts[1].StartsWith('/'))
                CaptureTarget(buffer.AsSpan(parts[0].Length + 1, parts[1].Length), parts[1], readTarget);
            if (parts.Length != 3 || parts[2] != "HTTP/1.1" || !parts[1].StartsWith('/'))
                throw new InvalidDataException("Invalid request line.");

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int remaining = maxHeader - size - 2;
            int count = 0;
            bool sawMaster = false, validMaster = false;
            while (true)
            {
                size = await ReadLineAsync(reader, buffer, Math.Min(MaxHeaderLine, remaining), token);
                remaining -= size + 2;
                if (remaining < 0) throw new InvalidDataException("Header too long.");
                if (size == 0) break;
                if (++count > 64) throw new InvalidDataException("Invalid header.");
                ParseHeader(buffer.AsSpan(0, size), headers, buffer.AsSpan(SecretOffset, SecretHexLength),
                    ref sawMaster, ref validMaster);
            }

            if (headers.ContainsKey("Transfer-Encoding")) throw new InvalidDataException("Unsupported encoding.");
            int length = 0;
            if (headers.TryGetValue("Content-Length", out var rawLength) &&
                (!int.TryParse(rawLength, NumberStyles.None, CultureInfo.InvariantCulture, out length) || length > 32768))
                throw new InvalidDataException("Invalid body length.");
            if (parts[0] != "POST" && length != 0) throw new InvalidDataException("Unexpected body.");
            byte[] body = new byte[length];
            await reader.ReadExactlyAsync(body, token);
            var request = new TunnelHttpRequest(parts[0], parts[1], headers, body)
                { sawMaster = sawMaster, HasValidDtlsMasterSecret = validMaster };
            if (validMaster && parts[0] == "CONNECT")
                Dtls12Offer.TryParse(buffer.AsSpan(SecretOffset, SecretHexLength),
                    headers.GetValueOrDefault("X-DTLS12-CipherSuite"), out request.dtlsOffer);
            return request;
        }
        finally
        {
            // 池可能丢弃归还的数组；释放本请求的明文时无条件擦除，而不依赖是否入池。
            CryptographicOperations.ZeroMemory(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void CaptureTarget(ReadOnlySpan<byte> raw, string parsed, Action<string> readTarget)
    {
        // 只取请求行实际收到的 origin-form，保留原有转义、查询串和片段。坏头或正文不影响已识别目标。
        string target;
        try { target = Ascii.IsValid(raw) ? parsed : StrictUtf8.GetString(raw); }
        catch (DecoderFallbackException) { return; }
        if (!target.Any(char.IsControl)) readTarget(target);
    }

    private static async ValueTask<int> ReadLineAsync(Stream reader, byte[] buffer, int limit, CancellationToken token)
    {
        for (int i = 0; i <= limit; i++)
        {
            if (await reader.ReadAsync(buffer.AsMemory(i, 1), token) == 0) throw new EndOfStreamException();
            if (buffer[i] != '\n') continue;
            if (i == 0 || buffer[i - 1] != '\r') throw new InvalidDataException("Invalid line ending.");
            return i - 1;
        }
        throw new InvalidDataException("Line too long.");
    }

    private static void ParseHeader(Span<byte> line, Dictionary<string, string> headers, Span<byte> pendingSecret,
        ref bool sawMaster, ref bool validMaster)
    {
        int split = line.IndexOf((byte)':');
        if (split <= 0) throw new InvalidDataException("Invalid header.");
        foreach (byte c in line)
            if (c == 127 || c < 32 && c != 9) throw new InvalidDataException("Invalid header.");
        string name = Encoding.ASCII.GetString(line[..split]);
        if (!name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) throw new InvalidDataException("Invalid header name.");
        if (name.Equals("X-DTLS-Master-Secret", StringComparison.OrdinalIgnoreCase))
        {
            var raw = line[(split + 1)..].Trim(" \t"u8);
            validMaster = !sawMaster && Dtls12Offer.IsValidMasterSecret(raw);
            sawMaster = true;
            if (validMaster) raw.CopyTo(pendingSecret);
            else CryptographicOperations.ZeroMemory(pendingSecret);
            CryptographicOperations.ZeroMemory(line);
            return;
        }
        string value = Encoding.ASCII.GetString(line[(split + 1)..]).Trim();
        if (name.Equals("X-DTLS12-CipherSuite", StringComparison.OrdinalIgnoreCase) && headers.ContainsKey(name))
        {
            // 歧义的 UDP offer 只禁用 DTLS，已认证的 CSTP 仍可继续。
            headers[name] = string.Empty;
            return;
        }
        if (name.Equals("Accept", StringComparison.OrdinalIgnoreCase) && headers.TryGetValue(name, out var existing))
        {
            headers[name] = string.Concat(existing, ",", value);
            return;
        }
        // 可忽略的协商扩展可重复。影响消息边界或权限的头只能出现一次。
        if (!headers.TryAdd(name, value) && (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("Cookie", StringComparison.OrdinalIgnoreCase) || name.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) || name.Equals("X-CSTP-MTU", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("X-CSTP-Address-Type", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Duplicate header.");
    }

    internal string? WebVpnCookie()
    {
        if (!Headers.TryGetValue("Cookie", out var raw)) return null;
        string? value = null;
        foreach (string item in raw.Split(';', StringSplitOptions.TrimEntries))
        {
            if (!item.StartsWith("webvpn=", StringComparison.Ordinal)) continue;
            if (value != null) return null;
            value = item[7..];
        }
        return value;
    }
}
