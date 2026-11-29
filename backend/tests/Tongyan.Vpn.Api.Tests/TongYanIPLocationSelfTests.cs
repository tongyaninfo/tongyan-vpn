using System.Net;
using System.Text;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class TongYanIPLocationSelfTests
{
    private static readonly IPLocationSettings Settings = new(true, "https", "location.example", 443, "dbip", 2, 1);

    [Theory]
    [InlineData("::ffff:8.8.8.8", "8.8.8.8")]
    [InlineData("2606:4700:0:0:0:0:0:1111", "2606:4700::1111")]
    public async Task SelfLookupUsesOriginObservedAddressAndPreventsSharedCaching(string observed, string expected)
    {
        using var adapter = new TongYanIPLocation(new HttpClient(new Stub(request =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("https://location.example/?db=dbip&format=json", request.RequestUri!.AbsoluteUri);
            Assert.Equal("application/json", Assert.Single(request.Headers.Accept).MediaType);
            Assert.True(request.Headers.CacheControl?.NoCache is true);
            Assert.True(request.Headers.CacheControl?.NoStore is true);
            return Location(observed);
        })));

        var result = await adapter.ResolveSelfAsync(Settings, CancellationToken.None);
        Assert.Equal(expected, result.Ip);
        Assert.Equal("resolved", result.Status);
        Assert.Equal("dbip", result.Source);
        Assert.Equal(0, result.Latitude);
        Assert.Equal(110.2, result.Longitude);
    }

    [Fact]
    public async Task SelfLookupKeepsObservedAddressWhenProviderHasNoCoordinates()
    {
        using var adapter = new TongYanIPLocation(new HttpClient(new Stub(_ => new(HttpStatusCode.OK)
        {
            Content = new StringContent("""
                {"success":true,"data":{"ip":"8.8.8.8","sources":[{"id":"dbip","status":"success",
                  "fields":{"country":"示例国家","latitude":0}}]}}
                """, Encoding.UTF8, "application/json")
        })));
        var result = await adapter.ResolveSelfAsync(Settings, CancellationToken.None);
        Assert.Equal("resolved", result.Status);
        Assert.Equal("8.8.8.8", result.Ip);
        Assert.Null(result.Latitude);
        Assert.Null(result.Longitude);
    }

    [Theory]
    [InlineData("10.0.0.8")]
    [InlineData("192.0.2.8")]
    [InlineData("100.64.0.8")]
    [InlineData("::ffff:192.168.0.8")]
    [InlineData("::1")]
    [InlineData("fd00::8")]
    [InlineData("2001:db8::8")]
    [InlineData("08.8.8.8")]
    [InlineData("8.8.8.8/32")]
    public async Task SelfLookupRejectsLocalReservedAndMalformedAddresses(string address)
    {
        using var adapter = new TongYanIPLocation(new HttpClient(new Stub(_ => Location(address))));
        var result = await adapter.ResolveSelfAsync(Settings, CancellationToken.None);
        Assert.Equal("failed", result.Status);
        Assert.Empty(result.Ip);
        Assert.Null(result.Latitude);
        Assert.Null(result.Longitude);
    }

    [Fact]
    public async Task ExplicitLookupStillRequiresTheSameAddress()
    {
        using var adapter = new TongYanIPLocation(new HttpClient(new Stub(request =>
        {
            Assert.Equal("https://location.example/?ip=1.1.1.1&db=dbip&format=json", request.RequestUri!.AbsoluteUri);
            return Location("8.8.8.8");
        })));
        var result = await adapter.ResolveAsync("1.1.1.1", Settings, CancellationToken.None);
        Assert.Equal("failed", result.Status);
        Assert.Equal("1.1.1.1", result.Ip);
        Assert.Null(result.Latitude);
        Assert.Null(result.Longitude);
    }

    private static HttpResponseMessage Location(string address) => new(HttpStatusCode.OK)
    {
        Content = new StringContent($$$"""
            {"success":true,"data":{"ip":"{{{address}}}","sources":[{"id":"dbip","status":"success",
              "fields":{"country":"示例国家","latitude":0,"longitude":110.2}}]}}
            """, Encoding.UTF8, "application/json")
    };

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> reply) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(reply(request));
    }
}
