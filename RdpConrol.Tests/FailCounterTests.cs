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

    [Fact]
    public void RegisterFail_KeepsHistoryAfterThreshold_ForSuccessAlert()
    {
        var counter = new FailCounter(2, 5, Array.Empty<string>(), 60);

        Assert.False(counter.RegisterFail("1.2.3.4", "DOMAIN\\alice", "Неверный пароль (0xC000006A)"));
        Assert.True(counter.RegisterFail("1.2.3.4", "DOMAIN\\alice", "Неверный пароль (0xC000006A)"));

        Assert.Equal(2, counter.GetRecentFailureCount("1.2.3.4"));
        Assert.Empty(counter.GetStatistics());

        counter.ResetForIp("1.2.3.4");
        Assert.Equal(0, counter.GetRecentFailureCount("1.2.3.4"));
    }

    [Fact]
    public void GetUserStatistics_AggregatesByLoginAndIp()
    {
        var counter = new FailCounter(5, 5, Array.Empty<string>());

        counter.RegisterFail("1.2.3.4", "DOMAIN\\alice", "Неверный пароль (0xC000006A)");
        counter.RegisterFail("1.2.3.4", "DOMAIN\\alice", "Пользователь не существует (0xC0000064)");
        counter.RegisterFail("1.2.3.4", "bob", "Неверный пароль (0xC000006A)");

        var stats = counter.GetUserStatistics();

        Assert.Equal(2, stats.Count);
        var alice = stats.Single(s => s.User == "DOMAIN\\alice");
        Assert.Equal("1.2.3.4", alice.Ip);
        Assert.Equal(2, alice.Count);
        Assert.Equal("Пользователь не существует (0xC0000064)", alice.Reason);
        Assert.Equal(1, stats.Single(s => s.User == "bob").Count);

        counter.ResetForIp("1.2.3.4");
        Assert.Empty(counter.GetUserStatistics());
    }

    [Fact]
    public void TrackedIps_AreCapped()
    {
        var counter = new FailCounter(1_000_000, 5, Array.Empty<string>());
        int total = FailCounter.MaxTrackedIps + 500;

        for (int i = 0; i < total; i++)
        {
            string ip = $"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}";
            counter.RegisterFail(ip, "user", "Неверный пароль (0xC000006A)");
        }

        Assert.True(counter.GetStatistics().Count <= FailCounter.MaxTrackedIps);
    }

    [Fact]
    public void TrackedUserEntries_AreCapped()
    {
        var counter = new FailCounter(1_000_000, 5, Array.Empty<string>());
        int total = FailCounter.MaxTrackedUserEntries + 500;

        for (int i = 0; i < total; i++)
            counter.RegisterFail("10.0.0.1", $"user{i}", "Неверный пароль (0xC000006A)");

        Assert.True(counter.GetUserStatistics().Count <= FailCounter.MaxTrackedUserEntries);
    }

    [Fact]
    public void SamplesPerUserEntry_AreCapped()
    {
        var counter = new FailCounter(1_000_000, 5, Array.Empty<string>());

        for (int i = 0; i < FailCounter.MaxSamplesPerUserEntry + 500; i++)
            counter.RegisterFail("10.0.0.1", "alice", "Неверный пароль (0xC000006A)");

        var stat = Assert.Single(counter.GetUserStatistics());
        Assert.Equal(FailCounter.MaxSamplesPerUserEntry, stat.Count);
    }

    [Fact]
    public void Constructor_RejectsInvalidSuccessAlertWindow()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new FailCounter(5, 5, Array.Empty<string>(), 0));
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
