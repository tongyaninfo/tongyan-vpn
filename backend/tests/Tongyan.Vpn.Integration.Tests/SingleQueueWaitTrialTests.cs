using System.Text;
using Tongyan.Vpn.Daemon.Options;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class SingleQueueWaitTrialTests
{
    [Theory]
    [InlineData("0", "Off")]
    [InlineData("0\n", "Off")]
    [InlineData("1000", "On")]
    [InlineData("1000\r\n", "On")]
    [InlineData("", "Unavailable")]
    [InlineData("1000\n0", "Unavailable")]
    [InlineData("1000\r\n ", "Unavailable")]
    public void ReadsOnlyACompleteSupportedValue(string text, string expected)
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Equal(expected, SingleQueueWaitTrial.ReadSetting(stream).ToString());
    }

    [Theory]
    [InlineData("0", false)]
    [InlineData("1\r\n", true)]
    [InlineData("0\n", false)]
    [InlineData("1\n1", null)]
    [InlineData("1\r\n ", null)]
    [InlineData("", null)]
    [InlineData("2", null)]
    public void DistinguishesBaselineFromAnInvalidBackpressureSwitch(string text, bool? expected)
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Equal(expected, ControlledTrialFile.ReadSwitch(stream));
    }
}
