using System.Buffers;
using System.Text;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class SendBufferBudgetTests
{
    [Theory]
    [InlineData(null, 32)]
    [InlineData("32", 32)]
    [InlineData("64", 64)]
    [InlineData("128", 128)]
    [InlineData("256", 256)]
    public void ReadsSupportedQueueSizes(string? setting, int frames) =>
        Assert.Equal(frames, SendQueueOptions.Parse(setting));

    [Theory]
    [InlineData("128", 128)]
    [InlineData("256", 256)]
    [InlineData("256\n", 256)]
    [InlineData("256\r\n", 256)]
    [InlineData("", 128)]
    [InlineData("32", 128)]
    [InlineData("0256", 128)]
    [InlineData("256 ", 128)]
    [InlineData("256\r\n256", 128)]
    public void LiveTrialOnlyAcceptsCompleteCapacityValues(string setting, int expected)
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(setting));
        Assert.Equal(expected, SendQueueOptions.ReadTrialFrames(stream));
    }

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("63")]
    [InlineData("257")]
    [InlineData("auto")]
    public void InvalidQueueSizeFailsWithConfigurationKey(string setting) =>
        Assert.Contains(SendQueueOptions.EnvironmentVariable,
            Assert.Throws<InvalidSendQueueConfigurationException>(() => SendQueueOptions.Parse(setting)).Message);

    [Fact]
    public void ChargesActualArrayLengthAndReturnsRejectedLargerArray()
    {
        const int usable = 128;
        var pool = new OversizedPool();
        // 首次租用占用 256 字节，剩余 144 字节足以发起下一次租用，但不足以接受实际数组。
        var budget = new SendBufferBudget(400);
        Assert.True(budget.TryRent(pool, usable, out var first));
        Assert.Equal(256, budget.UsedBytes);
        Assert.False(budget.TryRent(pool, usable, out _));
        Assert.Equal(256, budget.UsedBytes);
        Assert.Equal(2, pool.Rents);
        Assert.Equal(1, pool.Returns);
        budget.Return(pool, first, usable);
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(2, pool.Returns);
    }

    [Fact]
    public void ExhaustedBudgetAvoidsRentAndThrowingPoolReleasesReservation()
    {
        var pool = new OversizedPool();
        var budget = new SendBufferBudget(256);
        Assert.True(budget.TryRent(pool, 128, out var first));
        Assert.False(budget.TryRent(pool, 128, out _));
        Assert.Equal(1, pool.Rents);
        budget.Return(pool, first, 128);
        pool.FailRent = true;
        Assert.Throws<InvalidOperationException>(() => budget.TryRent(pool, 128, out _));
        Assert.Equal(0, budget.UsedBytes);
    }

    private sealed class OversizedPool : ArrayPool<byte>
    {
        public int Rents, Returns;
        public bool FailRent;

        public override byte[] Rent(int minimumLength)
        {
            Rents++;
            if (FailRent) throw new InvalidOperationException("Injected rent failure.");
            var bytes = new byte[minimumLength * 2];
            Array.Fill(bytes, (byte)0x79);
            return bytes;
        }

        public override void Return(byte[] array, bool clearArray = false)
        {
            // 即使校正实际容量失败立即退回，协议能够持有的区域也必须已擦除。
            Assert.True(array.AsSpan(0, array.Length / 2).IndexOfAnyExcept((byte)0) < 0);
            Returns++;
        }
    }
}
