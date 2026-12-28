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
        Assert.Equal(nameof(RdpActionType.NetworkDisable), settings.RdpMonitor.ActionType);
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
        Assert.Equal(nameof(RdpActionType.NetworkDisable), settings.RdpMonitor.ActionType);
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
