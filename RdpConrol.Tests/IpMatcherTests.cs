using RdpMonitorApp;

namespace RdpConrol.Tests;

public class IpMatcherTests
{
    [Theory]
    [InlineData("127.0.0.1", "LOCAL")]
    [InlineData("::1", "LOCAL")]
    [InlineData("::ffff:192.168.0.5", "192.168.0.5")]
    [InlineData(" 192.168.0.5 ", "192.168.0.5")]
    [InlineData("-", "LOCAL")]
    [InlineData("", "LOCAL")]
    [InlineData("not-an-ip", "LOCAL")]
    public void Normalize_ReturnsExpected(string input, string expected)
    {
        Assert.Equal(expected, IpMatcher.Normalize(input));
    }

    [Theory]
    [InlineData("192.168.1.10", "192.168.1.0/24", true)]
    [InlineData("192.168.2.10", "192.168.1.0/24", false)]
    [InlineData("192.168.1.10", "192.168.1.10", true)]
    [InlineData("::ffff:192.168.1.10", "192.168.1.0/24", true)]
    [InlineData("2001:db8::1", "2001:db8::/32", true)]
    [InlineData("2001:db9::1", "2001:db8::/32", false)]
    [InlineData("LOCAL", "local", true)]
    [InlineData("10.0.0.1", "LOCAL", false)]
    [InlineData("10.0.0.1", "10.0.0.0/8", true)]
    [InlineData("10.0.0.1", "10.0.0.0/33", false)]
    public void IsMatch_ReturnsExpected(string address, string pattern, bool expected)
    {
        Assert.Equal(expected, IpMatcher.IsMatch(address, pattern));
    }

    [Theory]
    [InlineData("192.168.0.1", true)]
    [InlineData("192.168.0.0/24", true)]
    [InlineData("2001:db8::/32", true)]
    [InlineData("LOCAL", true)]
    [InlineData("", false)]
    [InlineData("300.1.1.1", false)]
    [InlineData("10.0.0.0/33", false)]
    [InlineData("10.0.0.0/-1", false)]
    public void IsValidPattern_ReturnsExpected(string pattern, bool expected)
    {
        Assert.Equal(expected, IpMatcher.IsValidPattern(pattern));
    }
}
