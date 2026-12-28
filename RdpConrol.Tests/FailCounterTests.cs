using RdpMonitorApp;

namespace RdpConrol.Tests;

public class FailCounterTests
{
    [Fact]
    public void RegisterFail_ReachesThreshold_AndResetsCounter()
    {
        var counter = new FailCounter(2, 5, Array.Empty<string>());

        Assert.False(counter.RegisterFail("1.2.3.4"));
        Assert.True(counter.RegisterFail("1.2.3.4"));
        Assert.False(counter.RegisterFail("1.2.3.4"));
        Assert.True(counter.RegisterFail("1.2.3.4"));
    }

    [Fact]
    public void RegisterFail_WhiteListedAddresses_AreIgnored()
    {
        var counter = new FailCounter(1, 5, new[] { "10.0.0.0/8", "LOCAL", "::ffff:192.168.1.5" });

        Assert.False(counter.RegisterFail("10.1.2.3"));
        Assert.False(counter.RegisterFail("LOCAL"));
        Assert.False(counter.RegisterFail("192.168.1.5"));
        Assert.True(counter.RegisterFail("172.16.0.1"));
    }

    [Fact]
    public void ResetForIp_ClearsAttempts()
    {
        var counter = new FailCounter(2, 5, Array.Empty<string>());

        Assert.False(counter.RegisterFail("1.2.3.4"));
        counter.ResetForIp("1.2.3.4");
        Assert.False(counter.RegisterFail("1.2.3.4"));
        Assert.True(counter.RegisterFail("1.2.3.4"));
    }

    [Fact]
    public void GetStatistics_ReturnsOnlyCurrentAttempts()
    {
        var counter = new FailCounter(5, 5, Array.Empty<string>());

        counter.RegisterFail("1.2.3.4");
        counter.RegisterFail("1.2.3.4");
        counter.RegisterFail("5.6.7.8");

        var stats = counter.GetStatistics();

        Assert.Equal(2, stats["1.2.3.4"].Count);
        Assert.Equal(1, stats["5.6.7.8"].Count);
        Assert.DoesNotContain("9.9.9.9", stats.Keys);
    }

    [Theory]
    [InlineData(0, 5)]
    [InlineData(5, 0)]
    [InlineData(-1, 5)]
    public void Constructor_RejectsInvalidValues(int threshold, int windowMinutes)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new FailCounter(threshold, windowMinutes, Array.Empty<string>()));
    }
}
