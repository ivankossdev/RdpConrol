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

    [Fact]
    public async Task BlockIp_WaitsForExpiredCleanup_AndRecreatesRule()
    {
        const string ip = "203.0.113.9";
        string stateFile = NewTempStateFile();
        try
        {
            var saved = new[]
            {
                new BlockedIpInfo
                {
                    Ip = ip,
                    RuleName = "RdpConrol_Block_" + ip,
                    BlockedUntilUtc = DateTime.UtcNow.AddMinutes(-1)
                }
            };
            File.WriteAllText(stateFile, JsonSerializer.Serialize(saved));

            using var removeStarted = new ManualResetEventSlim();
            using var allowRemoveToFinish = new ManualResetEventSlim();
            var rules = new FakeFirewallRuleOperations
            {
                RuleExists = true,
                RemoveRuleAction = () =>
                {
                    removeStarted.Set();
                    allowRemoveToFinish.Wait(TimeSpan.FromSeconds(10));
                }
            };
            var blocker = new FirewallBlocker(stateFile, rules, HealthyFirewall);

            Task<int> cleanupTask = Task.Run(blocker.RemoveExpiredBlocks);
            Assert.True(removeStarted.Wait(TimeSpan.FromSeconds(5)));

            Task<bool> blockTask = Task.Run(() => blocker.BlockIp(ip, TimeSpan.FromMinutes(10), out _));
            await Task.Delay(300);

            // Пока идёт снятие истёкшей блокировки, продление той же IP должно ждать:
            // иначе снятие удалит только что созданное/продлённое правило.
            Assert.False(blockTask.IsCompleted);
            Assert.Equal(0, rules.EnsureCalls);

            allowRemoveToFinish.Set();

            int removed = await cleanupTask;
            bool blocked = await blockTask;

            Assert.Equal(1, removed);
            Assert.True(blocked);
            Assert.Equal(1, rules.EnsureCalls);

            var blocks = blocker.GetBlocks();
            Assert.Single(blocks);
            Assert.Equal(ip, blocks[0].Ip);
            Assert.True(blocks[0].BlockedUntilUtc > DateTime.UtcNow.AddMinutes(5));
        }
        finally
        {
            if (File.Exists(stateFile))
                File.Delete(stateFile);
        }
    }

    [Fact]
    public async Task BlockIp_SerializesRuleOperations()
    {
        string stateFile = NewTempStateFile();
        try
        {
            var rules = new FakeFirewallRuleOperations { EnsureDelay = TimeSpan.FromMilliseconds(100) };
            var blocker = new FirewallBlocker(stateFile, rules, HealthyFirewall);
            string[] ips = Enumerable.Range(1, 8).Select(i => "203.0.113." + i).ToArray();

            Task<bool>[] tasks = ips
                .Select(ip => Task.Run(() => blocker.BlockIp(ip, TimeSpan.FromMinutes(5), out _)))
                .ToArray();

            bool[] results = await Task.WhenAll(tasks);

            Assert.All(results, Assert.True);
            Assert.Equal(1, rules.MaxConcurrentRuleOperations);
            Assert.Equal(ips.Length, blocker.GetBlocks().Count);
        }
        finally
        {
            if (File.Exists(stateFile))
                File.Delete(stateFile);
        }
    }

    [Fact]
    public void RemoveExpiredBlocks_KeepsBlock_WhenRuleRemovalFails()
    {
        const string ip = "203.0.113.10";
        string stateFile = NewTempStateFile();
        try
        {
            var saved = new[]
            {
                new BlockedIpInfo
                {
                    Ip = ip,
                    RuleName = "RdpConrol_Block_" + ip,
                    BlockedUntilUtc = DateTime.UtcNow.AddMinutes(-1)
                }
            };
            File.WriteAllText(stateFile, JsonSerializer.Serialize(saved));

            var rules = new FakeFirewallRuleOperations
            {
                RuleExists = true,
                RemoveError = "Отказано в доступе."
            };
            var blocker = new FirewallBlocker(stateFile, rules, HealthyFirewall);

            int removed = blocker.RemoveExpiredBlocks();

            Assert.Equal(0, removed);
            Assert.Single(blocker.GetBlocks());
        }
        finally
        {
            if (File.Exists(stateFile))
                File.Delete(stateFile);
        }
    }

    private static FirewallHealth HealthyFirewall() => new()
    {
        IsEffective = true,
        Summary = "OK"
    };

    private sealed class FakeFirewallRuleOperations : IFirewallRuleOperations
    {
        private int _activeRuleOperations;
        private int _maxConcurrentRuleOperations;
        private int _ensureCalls;
        private int _removeCalls;

        public bool RuleExists { get; set; }
        public TimeSpan EnsureDelay { get; set; }
        public string? RemoveError { get; set; }
        public Action? RemoveRuleAction { get; set; }

        public int EnsureCalls => Volatile.Read(ref _ensureCalls);
        public int RemoveCalls => Volatile.Read(ref _removeCalls);
        public int MaxConcurrentRuleOperations => Volatile.Read(ref _maxConcurrentRuleOperations);

        public bool EnsureRule(string ip, string ruleName, out string error)
        {
            EnterRuleOperation();
            try
            {
                Interlocked.Increment(ref _ensureCalls);
                if (EnsureDelay > TimeSpan.Zero)
                    Thread.Sleep(EnsureDelay);
                RuleExists = true;
                error = "";
                return true;
            }
            finally
            {
                ExitRuleOperation();
            }
        }

        public bool IsRuleValid(string ip, string ruleName)
        {
            EnterRuleOperation();
            try
            {
                return RuleExists;
            }
            finally
            {
                ExitRuleOperation();
            }
        }

        public bool RemoveRule(string ruleName, out string error)
        {
            EnterRuleOperation();
            try
            {
                Interlocked.Increment(ref _removeCalls);
                RemoveRuleAction?.Invoke();
                if (!string.IsNullOrEmpty(RemoveError))
                {
                    error = RemoveError;
                    return false;
                }

                RuleExists = false;
                error = "";
                return true;
            }
            finally
            {
                ExitRuleOperation();
            }
        }

        public bool RemoveAllRules(out string error)
        {
            EnterRuleOperation();
            try
            {
                RuleExists = false;
                error = "";
                return true;
            }
            finally
            {
                ExitRuleOperation();
            }
        }

        private void EnterRuleOperation()
        {
            int active = Interlocked.Increment(ref _activeRuleOperations);
            int currentMax;
            do
            {
                currentMax = Volatile.Read(ref _maxConcurrentRuleOperations);
                if (active <= currentMax)
                    break;
            }
            while (Interlocked.CompareExchange(ref _maxConcurrentRuleOperations, active, currentMax) != currentMax);
        }

        private void ExitRuleOperation()
        {
            Interlocked.Decrement(ref _activeRuleOperations);
        }
    }
}
