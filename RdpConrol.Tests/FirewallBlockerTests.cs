using System.Text.Json;
using RdpMonitorApp;

namespace RdpConrol.Tests;

public class FirewallBlockerTests
{
    private static string NewTempStateFile()
        => Path.Combine(Path.GetTempPath(), "RdpConrolTests_" + Guid.NewGuid().ToString("N") + ".json");

    [Theory]
    [InlineData("LOCAL")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("not-an-ip")]
    public void BlockIp_RejectsLocalAndInvalidAddresses(string ip)
    {
        string stateFile = NewTempStateFile();
        try
        {
            var blocker = new FirewallBlocker(stateFile);
            Assert.False(blocker.BlockIp(ip, TimeSpan.FromMinutes(1), out string error));
            Assert.NotEmpty(error);
            Assert.Empty(blocker.GetBlocks());
        }
        finally
        {
            if (File.Exists(stateFile))
                File.Delete(stateFile);
        }
    }

    [Fact]
    public void BlockIp_RejectsNonPositiveDuration()
    {
        string stateFile = NewTempStateFile();
        try
        {
            var blocker = new FirewallBlocker(stateFile);
            Assert.False(blocker.BlockIp("203.0.113.5", TimeSpan.Zero, out string error));
            Assert.NotEmpty(error);
            Assert.Empty(blocker.GetBlocks());
        }
        finally
        {
            if (File.Exists(stateFile))
                File.Delete(stateFile);
        }
    }

    [Fact]
    public void BlockIp_RejectsWhenActiveBlockLimitIsReached()
    {
        string stateFile = NewTempStateFile();
        try
        {
            var saved = new List<BlockedIpInfo>();
            for (int i = 0; i < FirewallBlocker.MaxActiveBlocks; i++)
            {
                saved.Add(new BlockedIpInfo
                {
                    Ip = $"10.0.{(i >> 8) & 255}.{i & 255}",
                    RuleName = $"RdpConrol_Block_{i}",
                    BlockedUntilUtc = DateTime.UtcNow.AddMinutes(10)
                });
            }
            File.WriteAllText(stateFile, JsonSerializer.Serialize(saved));

            var blocker = new FirewallBlocker(stateFile);
            Assert.False(blocker.BlockIp("203.0.113.5", TimeSpan.FromMinutes(1), out string error));
            Assert.Contains("лимит", error);
            Assert.Equal(FirewallBlocker.MaxActiveBlocks, blocker.GetBlocks().Count);
        }
        finally
        {
            if (File.Exists(stateFile))
                File.Delete(stateFile);
        }
    }

    [Fact]
    public void Constructor_LoadsSavedBlocks()
    {
        string stateFile = NewTempStateFile();
        try
        {
            var saved = new[]
            {
                new BlockedIpInfo
                {
                    Ip = "203.0.113.5",
                    RuleName = "RdpConrol_Block_203.0.113.5",
                    BlockedUntilUtc = DateTime.UtcNow.AddMinutes(10)
                }
            };
            File.WriteAllText(stateFile, JsonSerializer.Serialize(saved));

            var blocker = new FirewallBlocker(stateFile);
            var blocks = blocker.GetBlocks();

            Assert.Single(blocks);
            Assert.Equal("203.0.113.5", blocks[0].Ip);
            Assert.Equal("RdpConrol_Block_203.0.113.5", blocks[0].RuleName);
        }
        finally
        {
            if (File.Exists(stateFile))
                File.Delete(stateFile);
        }
    }
}
