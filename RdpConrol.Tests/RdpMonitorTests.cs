using System.Collections.Concurrent;
using RdpMonitorApp;

namespace RdpConrol.Tests;

public class RdpMonitorTests
{
    [Fact]
    public async Task FailureThreshold_RaisesAlertOnBackgroundWorker_AndClearsCounter()
    {
        AppSettings settings = CreateSettings(RdpActionType.AlertOnly, threshold: 2);
        var actions = new FakeSystemActions();
        using var monitor = new RdpMonitor(settings, null, actions, attachWatcher: false);

        var alerts = new ConcurrentQueue<(string Message, int ThreadId)>();
        using var alertSignal = new SemaphoreSlim(0);
        monitor.AlertRaised += message =>
        {
            alerts.Enqueue((message, Environment.CurrentManagedThreadId));
            alertSignal.Release();
        };

        int eventThreadId = Environment.CurrentManagedThreadId;

        monitor.ProcessEventData(4625, FailureData("203.0.113.5", 3));
        Assert.False(await alertSignal.WaitAsync(TimeSpan.FromMilliseconds(200)));
        Assert.Equal(1, monitor.GetStatistics()["203.0.113.5"].Count);

        monitor.ProcessEventData(4625, FailureData("203.0.113.5", 3));

        Assert.True(await alertSignal.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(alerts.TryDequeue(out var alert));
        Assert.Contains("203.0.113.5", alert.Message);
        Assert.Contains("подбора пароля", alert.Message);
        Assert.NotEqual(eventThreadId, alert.ThreadId);
        Assert.Empty(monitor.GetStatistics());
    }

    [Fact]
    public async Task SuccessAfterFailures_RaisesAlert_AndResetsFailureHistory()
    {
        AppSettings settings = CreateSettings(RdpActionType.AlertOnly, threshold: 2);
        var actions = new FakeSystemActions();
        using var monitor = new RdpMonitor(settings, null, actions, attachWatcher: false);

        var successAlerts = new ConcurrentQueue<string>();
        monitor.AlertRaised += message =>
        {
            if (message.Contains("Успешный вход", StringComparison.Ordinal))
                successAlerts.Enqueue(message);
        };

        monitor.ProcessEventData(4625, FailureData("203.0.113.5", 3));
        monitor.ProcessEventData(4625, FailureData("203.0.113.5", 3));
        monitor.ProcessEventData(4624, SuccessData("203.0.113.5", 2));

        await WaitUntilAsync(() => successAlerts.Count >= 1, "Не появилось оповещение об успешном входе после серии неудач.");
        Assert.Contains("Возможен подбор пароля", successAlerts.First());

        monitor.ProcessEventData(4624, SuccessData("203.0.113.5", 2));
        await Task.Delay(200);
        Assert.Single(successAlerts);
    }

    [Fact]
    public async Task FirewallBlockAction_IsPassedToSystemActions()
    {
        AppSettings settings = CreateSettings(RdpActionType.FirewallBlock, threshold: 2, blockDurationMinutes: 7);
        var actions = new FakeSystemActions();
        using var monitor = new RdpMonitor(settings, null, actions, attachWatcher: false);

        using var alertSignal = new SemaphoreSlim(0);
        var alerts = new ConcurrentQueue<string>();
        monitor.AlertRaised += message =>
        {
            alerts.Enqueue(message);
            alertSignal.Release();
        };

        monitor.ProcessEventData(4625, FailureData("203.0.113.6", 3));
        monitor.ProcessEventData(4625, FailureData("203.0.113.6", 3));

        Assert.True(actions.BlockCalled.Wait(TimeSpan.FromSeconds(5)));
        Assert.Equal("203.0.113.6", actions.LastBlock?.Ip);
        Assert.Equal(TimeSpan.FromMinutes(7), actions.LastBlock?.Duration);

        Assert.True(await alertSignal.WaitAsync(TimeSpan.FromSeconds(5)));
        await WaitUntilAsync(() => alerts.Any(a => a.Contains("заблокирован")), "Не появилось оповещение о блокировке IP.");
        Assert.Empty(monitor.GetStatistics());
    }

    [Fact]
    public async Task NetworkDisableAction_DisablesNetwork_AndSuccessRestoresIt()
    {
        AppSettings settings = CreateSettings(RdpActionType.NetworkDisable, threshold: 2);
        var actions = new FakeSystemActions();
        using var monitor = new RdpMonitor(settings, null, actions, attachWatcher: false);

        monitor.ProcessEventData(4625, FailureData("203.0.113.7", 3));
        monitor.ProcessEventData(4625, FailureData("203.0.113.7", 3));

        Assert.True(actions.DisableCalled.Wait(TimeSpan.FromSeconds(5)));
        await WaitUntilAsync(() => monitor.IsNetworkDisabled, "Сеть не была помечена как отключённая.");
        Assert.Equal(1, actions.DisableCalls);

        monitor.ProcessEventData(4624, SuccessData("203.0.113.7", 2));

        Assert.True(actions.EnableCalled.Wait(TimeSpan.FromSeconds(5)));
        await WaitUntilAsync(() => !monitor.IsNetworkDisabled, "Сеть не была восстановлена после успешного входа.");
        Assert.Equal(1, actions.EnableCalls);
        Assert.False(actions.IsNetworkDisabled);
    }

    [Fact]
    public void FailureLogonTypes_AndWhiteList_AreFiltered()
    {
        AppSettings settings = CreateSettings(
            RdpActionType.AlertOnly,
            threshold: 5,
            whiteList: new[] { "203.0.113.7" });
        var actions = new FakeSystemActions();
        using var monitor = new RdpMonitor(settings, null, actions, attachWatcher: false);

        monitor.ProcessEventData(4625, FailureData("203.0.113.5", 2));
        monitor.ProcessEventData(4625, FailureData("203.0.113.7", 3));
        monitor.ProcessEventData(4625, FailureData("203.0.113.8", 10));

        var stats = monitor.GetStatistics();
        Assert.Single(stats);
        Assert.Equal(1, stats["203.0.113.8"].Count);
        Assert.True(monitor.IsWhiteListed("203.0.113.7"));
        Assert.False(monitor.IsWhiteListed("203.0.113.8"));
    }

    [Fact]
    public async Task NetworkSuccessAfterFailures_RaisesSeparateAlert()
    {
        AppSettings settings = CreateSettings(RdpActionType.AlertOnly, threshold: 2);
        var actions = new FakeSystemActions();
        using var monitor = new RdpMonitor(settings, null, actions, attachWatcher: false);

        var alerts = new ConcurrentQueue<string>();
        monitor.AlertRaised += alerts.Enqueue;

        monitor.ProcessEventData(4625, FailureData("203.0.113.5", 3));
        monitor.ProcessEventData(4625, FailureData("203.0.113.5", 3));
        monitor.ProcessEventData(4624, SuccessData("203.0.113.5", 3));

        await WaitUntilAsync(
            () => alerts.Any(a => a.Contains("Успешный сетевой вход", StringComparison.Ordinal)),
            "Не появилось предупреждение об успешном сетевом входе после серии неудач.");

        string message = alerts.First(a => a.Contains("Успешный сетевой вход", StringComparison.Ordinal));
        Assert.Contains("LogonType 3", message);
        Assert.Empty(monitor.GetStatistics());
    }

    private static AppSettings CreateSettings(
        RdpActionType actionType,
        int threshold = 2,
        string[]? whiteList = null,
        int blockDurationMinutes = 30)
    {
        var settings = new AppSettings();
        settings.RdpMonitor.ActionType = actionType.ToString();
        settings.RdpMonitor.FailThreshold = threshold;
        settings.RdpMonitor.WindowMinutes = 5;
        settings.RdpMonitor.SuccessAlertWindowMinutes = 60;
        settings.RdpMonitor.BlockDurationMinutes = blockDurationMinutes;
        settings.RdpMonitor.WhiteList = whiteList ?? Array.Empty<string>();
        settings.RdpMonitor.NetworkAdapterName = "";
        settings.Logging.Enabled = false;
        settings.Normalize();
        return settings;
    }

    private static Dictionary<string, string> FailureData(string ip, int logonType) => new(StringComparer.OrdinalIgnoreCase)
    {
        ["IpAddress"] = ip,
        ["TargetUserName"] = "alice",
        ["TargetDomainName"] = "DOMAIN",
        ["WorkstationName"] = "WS-01",
        ["LogonType"] = logonType.ToString(),
        ["Status"] = "0xC000006D",
        ["SubStatus"] = "0xC000006A",
        ["AuthenticationPackageName"] = "Negotiate",
        ["LogonProcessName"] = "NtLmSsp",
        ["ProcessName"] = "-"
    };

    private static Dictionary<string, string> SuccessData(string ip, int logonType) => new(StringComparer.OrdinalIgnoreCase)
    {
        ["IpAddress"] = ip,
        ["TargetUserName"] = "alice",
        ["TargetDomainName"] = "DOMAIN",
        ["WorkstationName"] = "WS-01",
        ["LogonType"] = logonType.ToString()
    };

    private static async Task WaitUntilAsync(Func<bool> condition, string failureMessage, int timeoutMs = 5_000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
                Assert.Fail(failureMessage);

            await Task.Delay(25);
        }
    }

    private sealed class FakeSystemActions : IRdpSystemActions
    {
        private readonly object _sync = new();
        private bool _networkDisabled;

        public bool IsNetworkDisabled
        {
            get
            {
                lock (_sync)
                    return _networkDisabled;
            }
        }

        public bool BlockResult { get; set; } = true;
        public string BlockError { get; set; } = "";
        public bool DisableResult { get; set; } = true;
        public bool EnableResult { get; set; } = true;
        public bool ShutdownResult { get; set; } = true;

        public (string Ip, TimeSpan Duration)? LastBlock { get; private set; }
        public int BlockCalls { get; private set; }
        public int DisableCalls { get; private set; }
        public int EnableCalls { get; private set; }
        public int ShutdownCalls { get; private set; }

        public ManualResetEventSlim BlockCalled { get; } = new();
        public ManualResetEventSlim DisableCalled { get; } = new();
        public ManualResetEventSlim EnableCalled { get; } = new();

        public bool BlockIp(string ip, TimeSpan duration, out string error)
        {
            lock (_sync)
            {
                BlockCalls++;
                LastBlock = (ip, duration);
            }

            BlockCalled.Set();
            error = BlockError;
            return BlockResult;
        }

        public bool DisableNetwork(string? adapterName)
        {
            lock (_sync)
                DisableCalls++;

            DisableCalled.Set();
            return DisableResult;
        }

        public bool EnableNetwork(string? adapterName)
        {
            lock (_sync)
                EnableCalls++;

            EnableCalled.Set();
            return EnableResult;
        }

        public bool Shutdown(int delaySeconds)
        {
            lock (_sync)
                ShutdownCalls++;

            return ShutdownResult;
        }

        public void SetNetworkDisabled(bool disabled)
        {
            lock (_sync)
                _networkDisabled = disabled;
        }
    }
}
