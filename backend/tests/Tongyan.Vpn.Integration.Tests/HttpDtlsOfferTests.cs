using System.Text;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class HttpDtlsOfferTests
{
    // 入口测试只使用固定合成数据，覆盖头顺序、重复降级和所有权转移。
    private const string SuiteHeader = "X-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384";
    private static readonly string Secret = string.Concat(Enumerable.Repeat("1f", Dtls12Offer.MasterSecretLength));
    private static readonly string SecretHeader = "x-dtls-master-secret:\t" + Secret + "\t";

    private static Task<TunnelHttpRequest> ReadAsync(string headers, string method = "CONNECT")
    {
        var input = new MemoryStream(Encoding.ASCII.GetBytes($"{method} /CSCOSSLC/tunnel HTTP/1.1\r\n{headers}\r\n\r\n"));
        return TunnelHttpRequest.ReadAsync(input, default);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SecretNeverBecomesAStringHeaderAndOwnershipIsTransferredOnce(bool masterFirst)
    {
        string headers = masterFirst ? $"{SecretHeader}\r\n{SuiteHeader}" : $"{SuiteHeader}\r\n{SecretHeader}";
        using var request = await ReadAsync(headers);
        Assert.True(request.HasValidDtlsMasterSecret);
        Assert.False(request.Headers.ContainsKey("X-DTLS-Master-Secret"));
        Assert.DoesNotContain(Secret, request.ToString()!, StringComparison.OrdinalIgnoreCase);
        using var offer = request.TakeDtls12Offer();
        Assert.NotNull(offer);
        Assert.Null(request.TakeDtls12Offer());
        request.Dispose();
        Assert.True(offer.MasterSecret.IndexOfAnyExcept((byte)0x1f) < 0);
    }

    [Theory]
    [InlineData("duplicate-master", false)]
    [InlineData("duplicate-suite", true)]
    [InlineData("invalid-hex", false)]
    [InlineData("invalid-then-valid", false)]
    [InlineData("legacy-only", true)]
    [InlineData("missing-master", false)]
    public async Task InvalidDtlsStillYieldsValidCstpRequest(string scenario, bool validMaster)
    {
        string headers = scenario switch
        {
            "duplicate-master" => $"{SecretHeader}\r\n{SuiteHeader}\r\n{SecretHeader}",
            "duplicate-suite" => $"{SuiteHeader}\r\n{SecretHeader}\r\n{SuiteHeader.ToLowerInvariant()}",
            "invalid-hex" => $"{SuiteHeader}\r\nX-DTLS-Master-Secret: {Secret[..^1]}g",
            "invalid-then-valid" => $"X-DTLS-Master-Secret: broken\r\n{SecretHeader}\r\n{SuiteHeader}",
            "legacy-only" => $"{SecretHeader}\r\nX-DTLS-CipherSuite: {Dtls12Offer.CipherSuiteName}",
            _ => SuiteHeader
        };
        using var request = await ReadAsync("X-CSTP-MTU: 1400\r\n" + headers);
        Assert.Equal("1400", request.Headers["X-CSTP-MTU"]);
        Assert.False(request.Headers.ContainsKey("X-DTLS-Master-Secret"));
        Assert.Equal(validMaster, request.HasValidDtlsMasterSecret);
        Assert.Null(request.TakeDtls12Offer());
    }

    [Fact]
    public async Task UnclaimedOrNonConnectOfferCannotEscapeRequestScope()
    {
        using var connect = await ReadAsync($"{SecretHeader}\r\n{SuiteHeader}");
        connect.Dispose();
        Assert.Null(connect.TakeDtls12Offer());
        using var get = await ReadAsync($"{SecretHeader}\r\n{SuiteHeader}\r\nAccept: text/html", "GET");
        Assert.False(get.Headers.ContainsKey("X-DTLS-Master-Secret"));
        Assert.Null(get.TakeDtls12Offer());
    }

    [Fact]
    public async Task InvalidHeaderAfterSecretRemainsGeneric()
    {
        var error = await Assert.ThrowsAsync<InvalidDataException>(() => ReadAsync($"{SecretHeader}\r\nBad line"));
        Assert.DoesNotContain(Secret, error.Message, StringComparison.OrdinalIgnoreCase);
    }
}
