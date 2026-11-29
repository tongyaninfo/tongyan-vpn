using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;

namespace Tongyan.Vpn.Protocol;

// Cisco 公开 CONNECT 报文（文档 222430）中，DTLS 1.2 的套件名单与旧版分开协商。
// 此对象只在 TLS 已认证会话内使用。调用方拥有一次短租约，导入 DTLS 实现后立即释放。
public sealed class Dtls12Offer : IDisposable
{
    public const string CipherSuiteName = "ECDHE-RSA-AES256-GCM-SHA384";
    public const ushort CipherSuiteId = 0xc030;
    public const int SessionIdLength = 32;
    public const int MasterSecretLength = 48;

    private byte[]? masterSecret;

    private Dtls12Offer(byte[] masterSecret) => this.masterSecret = masterSecret;

    public ReadOnlySpan<byte> MasterSecret => masterSecret ?? throw new ObjectDisposedException(nameof(Dtls12Offer));

    // 原始主密钥只接受请求行缓冲中的 ASCII 十六进制，避免生成无法主动清除的字符串。
    public static bool IsValidMasterSecret(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length != MasterSecretLength * 2) return false;
        foreach (byte value in encoded)
            if (!char.IsAsciiHexDigit((char)value)) return false;
        return true;
    }

    public static bool TryParse(ReadOnlySpan<byte> encodedMasterSecret, string? suites,
        [NotNullWhen(true)] out Dtls12Offer? offer)
    {
        offer = null;
        if (encodedMasterSecret.Length != MasterSecretLength * 2 || suites == null ||
            suites.Length is 0 or > 4096 || !SupportsCipher(suites)) return false;
        byte[] bytes = new byte[MasterSecretLength];
        if (Convert.FromHexString(encodedMasterSecret, bytes, out _, out int written) != OperationStatus.Done ||
            written != bytes.Length)
        {
            CryptographicOperations.ZeroMemory(bytes);
            return false;
        }
        offer = new(bytes);
        return true;
    }

    private static bool SupportsCipher(ReadOnlySpan<char> list)
    {
        bool offered = false;
        foreach (var part in list.Split(':'))
        {
            var token = list[part];
            if (token.IsEmpty) return false;
            foreach (char c in token)
                if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')) return false;
            if (!token.SequenceEqual(CipherSuiteName)) continue;
            if (offered) return false;
            offered = true;
        }
        return offered;
    }

    public static string ResponseHeaders(ReadOnlySpan<byte> sessionId, int port, int mtu)
    {
        if (sessionId.Length != SessionIdLength)
            throw new ArgumentException("Invalid DTLS session ID length.", nameof(sessionId));
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, ushort.MaxValue);
        if (mtu is < 576 or > 1500) throw new ArgumentOutOfRangeException(nameof(mtu));
        // 只回服务器分配的会话标识与选定参数。主密钥来自已认证 CONNECT，绝不回显。
        return string.Create(CultureInfo.InvariantCulture,
            $"X-DTLS-Session-ID: {Convert.ToHexString(sessionId)}\r\n" +
            $"X-DTLS-Port: {port}\r\nX-DTLS-Keepalive: 20\r\nX-DTLS-DPD: 30\r\n" +
            $"X-DTLS-MTU: {mtu}\r\nX-DTLS12-CipherSuite: {CipherSuiteName}\r\n");
    }

    public void Dispose()
    {
        var bytes = Interlocked.Exchange(ref masterSecret, null);
        if (bytes != null) CryptographicOperations.ZeroMemory(bytes);
    }
}
