using System.Text;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Protocol.Tests;

public sealed class Dtls12OfferTests
{
    // 按 Cisco 文档 222430 的 CONNECT 关联头合成，密钥、会话 ID 均为离线测试数据。
    // https://www.cisco.com/c/en/us/support/docs/security/anyconnect-secure-mobility-client-v4x/222430-understanding-the-anyconnect-ssl-vpn-con.html
    private static readonly byte[] TestSecret = Enumerable.Range(1, 48).Select(n => (byte)n).ToArray();
    private static readonly byte[] TestHex = Encoding.ASCII.GetBytes(Convert.ToHexString(TestSecret).ToLowerInvariant());
    private const string Supported = "ECDHE-RSA-AES256-GCM-SHA384";

    [Fact]
    public void MatchesTheOfferedDtls12SuiteAndClearsTheDecodedSecretOnDispose()
    {
        Assert.True(Dtls12Offer.TryParse(TestHex, $"ECDHE-ECDSA-AES256-GCM-SHA384:{Supported}:AES128-GCM-SHA256", out var offer));
        using (offer)
        {
            ReadOnlySpan<byte> borrowed = offer.MasterSecret;
            Assert.True(borrowed.SequenceEqual(TestSecret));
            Assert.Equal(0xc030, (int)Dtls12Offer.CipherSuiteId);
            Assert.DoesNotContain(Encoding.ASCII.GetString(TestHex), offer.ToString()!, StringComparison.OrdinalIgnoreCase);
            offer.Dispose();
            Assert.True(borrowed.IndexOfAnyExcept((byte)0) < 0);
            Assert.Throws<ObjectDisposedException>(() => offer.MasterSecret.ToArray());
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ECDHE-ECDSA-AES256-GCM-SHA384")]
    [InlineData("OC-DTLS1_2-AES256-GCM")]
    [InlineData("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")]
    [InlineData("ECDHE-RSA-AES256-GCM-SHA384-EXTRA")]
    [InlineData("ecdhe-rsa-aes256-gcm-sha384")]
    [InlineData(Supported + ":" + Supported)]
    [InlineData(Supported + ":")]
    [InlineData(":" + Supported)]
    [InlineData(Supported + "\r\nX-Forged")]
    [InlineData(Supported + ",AES128-GCM-SHA256")]
    public void UnsupportedOrMalformedListsLeaveCstpAvailable(string? suites)
    {
        Assert.False(Dtls12Offer.TryParse(TestHex, suites, out var offer));
        Assert.Null(offer);
    }

    [Fact]
    public void InvalidOrOutOfBoundsSecretsAndNamesAreRejected()
    {
        Assert.False(Dtls12Offer.TryParse(TestHex, new string('A', 4096) + ":" + Supported, out _));
        foreach (byte[] invalid in new byte[][] { [], TestHex[2..], [..TestHex, 48, 48], [..TestHex[..^2], 255, 0] })
        {
            Assert.False(Dtls12Offer.IsValidMasterSecret(invalid));
            Assert.False(Dtls12Offer.TryParse(invalid, Supported, out _));
        }
        Assert.True(Dtls12Offer.IsValidMasterSecret(TestHex));
    }

    [Fact]
    public void ResponseAdvertisesJustTheRegisteredSessionAndVersionedCipher()
    {
        var id = Enumerable.Range(0, 32).Select(n => (byte)n).ToArray();
        string headers = Dtls12Offer.ResponseHeaders(id, 443, 1390);
        Assert.Equal($"X-DTLS-Session-ID: {Convert.ToHexString(id)}\r\nX-DTLS-Port: 443\r\nX-DTLS-Keepalive: 20\r\nX-DTLS-DPD: 30\r\nX-DTLS-MTU: 1390\r\nX-DTLS12-CipherSuite: {Supported}\r\n", headers);
        Assert.Throws<ArgumentException>(() => Dtls12Offer.ResponseHeaders(id.AsSpan(1), 443, 1390));
        Assert.Throws<ArgumentOutOfRangeException>(() => Dtls12Offer.ResponseHeaders(id, 65536, 1390));
        Assert.Throws<ArgumentOutOfRangeException>(() => Dtls12Offer.ResponseHeaders(id, 0, 1390));
        Assert.Throws<ArgumentOutOfRangeException>(() => Dtls12Offer.ResponseHeaders(id, 443, 575));
        Assert.Throws<ArgumentOutOfRangeException>(() => Dtls12Offer.ResponseHeaders(id, 443, 1501));
    }
}
