using RdpMonitorApp;

namespace RdpConrol.Tests;

public class AppSettingsTests
{
    [Fact]
    public void Defaults_AreValid()
    {
        var settings = new AppSettings();
        settings.Normalize();

        Assert.Empty(settings.Validate());
        Assert.Equal(nameof(RdpActionType.FirewallBlock), settings.RdpMonitor.ActionType);
        Assert.Equal(30, settings.RdpMonitor.BlockDurationMinutes);
        Assert.Equal(60, settings.RdpMonitor.SuccessAlertWindowMinutes);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(525601)]
    public void Validate_RejectsInvalidSuccessAlertWindow(int minutes)
    {
        var settings = new AppSettings();
        settings.RdpMonitor.SuccessAlertWindowMinutes = minutes;

        Assert.Contains(settings.Validate(), e => e.Contains("SuccessAlertWindowMinutes"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(525601)]
    public void Validate_RejectsInvalidBlockDuration(int minutes)
    {
        var settings = new AppSettings();
        settings.RdpMonitor.BlockDurationMinutes = minutes;

        Assert.Contains(settings.Validate(), e => e.Contains("BlockDurationMinutes"));
    }

    [Theory]
    [InlineData("FirewallBlock", RdpActionType.FirewallBlock)]
    [InlineData("firewallblock", RdpActionType.FirewallBlock)]
    [InlineData("AlertOnly", RdpActionType.AlertOnly)]
    [InlineData("NetworkDisable", RdpActionType.NetworkDisable)]
    [InlineData("Shutdown", RdpActionType.Shutdown)]
    public void TryParseActionType_RecognizesKnownValues(string value, RdpActionType expected)
    {
        Assert.True(AppSettings.TryParseActionType(value, out RdpActionType actual));
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("Unknown")]
    [InlineData("")]
    [InlineData(null)]
    public void TryParseActionType_RejectsUnknownValues(string? value)
    {
        Assert.False(AppSettings.TryParseActionType(value, out _));
    }

    [Fact]
    public void Validate_RejectsUnknownActionType()
    {
        var settings = new AppSettings();
        settings.RdpMonitor.ActionType = "ShutDownAll";

        Assert.Contains(settings.Validate(), e => e.Contains("ActionType"));
    }

    [Theory]
    [InlineData(0, 5)]
    [InlineData(5, 0)]
    [InlineData(5, -1)]
    public void Validate_RejectsInvalidThresholdOrWindow(int threshold, int windowMinutes)
    {
        var settings = new AppSettings();
        settings.RdpMonitor.FailThreshold = threshold;
        settings.RdpMonitor.WindowMinutes = windowMinutes;

        Assert.NotEmpty(settings.Validate());
    }

    [Fact]
    public void Normalize_FixesNullsAndWhitespace()
    {
        var settings = new AppSettings
        {
            RdpMonitor = new RdpMonitorConfig
            {
                WhiteList = null!,
                ActionType = null!,
                NetworkAdapterName = null!,
                FailureLogonTypes = null!,
                SuccessLogonTypes = null!
            },
            Logging = new LoggingConfig { FilePrefix = " " }
        };

        settings.Normalize();

        Assert.Empty(settings.Validate());
        Assert.Empty(settings.RdpMonitor.WhiteList);
        Assert.Equal(nameof(RdpActionType.FirewallBlock), settings.RdpMonitor.ActionType);
        Assert.Equal("", settings.RdpMonitor.NetworkAdapterName);
        Assert.NotEmpty(settings.RdpMonitor.FailureLogonTypes);
        Assert.NotEmpty(settings.RdpMonitor.SuccessLogonTypes);
        Assert.Equal("RdpMonitor", settings.Logging.FilePrefix);
    }

    [Fact]
    public void Normalize_TrimsAndDeduplicatesWhiteList()
    {
        var settings = new AppSettings();
        settings.RdpMonitor.WhiteList = new[] { " 10.0.0.1 ", "", " ", "10.0.0.1" };

        settings.Normalize();

        Assert.Equal(new[] { "10.0.0.1" }, settings.RdpMonitor.WhiteList);
    }

    [Theory]
    [InlineData("300.1.1.1")]
    [InlineData("10.0.0.0/33")]
    [InlineData("bad host")]
    public void Validate_RejectsInvalidWhiteListEntry(string entry)
    {
        var settings = new AppSettings();
        settings.RdpMonitor.WhiteList = new[] { entry };

        Assert.NotEmpty(settings.Validate());
    }
}
