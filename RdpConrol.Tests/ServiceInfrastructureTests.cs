using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using RdpMonitorApp;

namespace RdpConrol.Tests;

public class ServiceInfrastructureTests
{
    [Fact]
    public void ServiceLogBuffer_SplitsLines_AndTracksSequences()
    {
        var buffer = new ServiceLogBuffer();

        buffer.WriteLine("first");
        buffer.Write("second");
        buffer.WriteLine();
        buffer.AddLine("third\r\nfourth");

        var (entries, lastSequence) = buffer.GetSince(0);

        Assert.Equal(4, entries.Length);
        Assert.Equal(new[] { "first", "second", "third", "fourth" }, entries.Select(e => e.Message));
        Assert.Equal(4, lastSequence);

        var (next, nextLastSequence) = buffer.GetSince(2);

        Assert.Equal(new[] { "third", "fourth" }, next.Select(e => e.Message));
        Assert.Equal(4, nextLastSequence);
    }

    [Fact]
    public void ServiceLogBuffer_TrimsOldEntries()
    {
        var buffer = new ServiceLogBuffer();
        for (int i = 1; i <= 2_100; i++)
            buffer.AddLine("line " + i);

        var (entries, lastSequence) = buffer.GetSince(0);

        Assert.Equal(2_000, entries.Length);
        Assert.Equal(101, entries[0].Sequence);
        Assert.Equal(2_100, lastSequence);
        Assert.Equal("line 2100", entries[^1].Message);
    }

    [Fact]
    public void NotificationBuffer_ReturnsOnlyNewAlerts()
    {
        var buffer = new NotificationBuffer();
        for (int i = 1; i <= 205; i++)
            buffer.Add("alert " + i);

        var (entries, lastSequence) = buffer.GetSince(204);

        AlertLine alert = Assert.Single(entries);
        Assert.Equal(205, alert.Sequence);
        Assert.Equal("alert 205", alert.Message);
        Assert.Equal(205, lastSequence);
    }

    [Fact]
    public void ControlProtocol_JsonRoundTrip_PreservesSettingsAndUnicode()
    {
        var request = new ControlRequest
        {
            Action = ControlProtocol.ActionUpdateSettings,
            IncludeDetails = true,
            SinceLogSequence = 42,
            SinceAlertSequence = 7,
            Settings = new AppSettings
            {
                RdpMonitor = new RdpMonitorConfig
                {
                    WhiteList = new[] { "10.0.0.0/8", "LOCAL" },
                    FailThreshold = 10,
                    WindowMinutes = 15,
                    ActionType = nameof(RdpActionType.AlertOnly),
                    NetworkAdapterName = "Сеть 2"
                }
            }
        };

        string json = JsonSerializer.Serialize(request, ControlProtocol.JsonOptions);
        ControlRequest? copy = JsonSerializer.Deserialize<ControlRequest>(json, ControlProtocol.JsonOptions);

        Assert.NotNull(copy);
        Assert.Equal(ControlProtocol.ActionUpdateSettings, copy!.Action);
        Assert.True(copy.IncludeDetails);
        Assert.Equal(42, copy.SinceLogSequence);
        Assert.Equal(7, copy.SinceAlertSequence);
        Assert.NotNull(copy.Settings);
        Assert.Equal("Сеть 2", copy.Settings!.RdpMonitor.NetworkAdapterName);
        Assert.Equal(10, copy.Settings.RdpMonitor.FailThreshold);
        Assert.Equal(new[] { "10.0.0.0/8", "LOCAL" }, copy.Settings.RdpMonitor.WhiteList);
    }

    [Fact]
    public async Task ControlPipeServer_AndClient_ExchangeRequestAndResponse()
    {
        string pipeName = "RdpConrol.Test." + Guid.NewGuid().ToString("N");
        var log = new ServiceLogBuffer();
        var handler = new FakeControlHandler(log);

        using var server = new ControlPipeServer(handler, CreateCurrentUserPipeSecurity(), pipeName);
        var client = new ControlPipeClient(pipeName);

        ControlResponse response = await client.SendAsync(
            new ControlRequest
            {
                Action = "GetSnapshot",
                IncludeDetails = true,
                SinceLogSequence = 3,
                SinceAlertSequence = 5
            },
            TimeSpan.FromSeconds(3),
            TimeSpan.FromSeconds(3));

        Assert.True(response.Success);
        Assert.NotNull(response.Snapshot);
        Assert.NotNull(handler.LastRequest);
        Assert.Equal("GetSnapshot", handler.LastRequest!.Action);
        Assert.True(handler.LastRequest.IncludeDetails);
        Assert.Equal(3, handler.LastRequest.SinceLogSequence);
        Assert.Equal(5, handler.LastRequest.SinceAlertSequence);

        IpFailureStatDto stat = Assert.Single(response.Snapshot!.IpStatistics);
        Assert.Equal("203.0.113.5", stat.Ip);
        Assert.Equal(2, stat.Count);
    }

    [Fact]
    public void ProcessInstanceLease_AllowsOnlyOneOwner_AndCanBeReacquiredAfterDispose()
    {
        string name = @"Local\RdpConrol.Test." + Guid.NewGuid().ToString("N");

        using (var first = new ProcessInstanceLease(name))
        {
            Assert.True(first.IsAcquired);

            using (var second = new ProcessInstanceLease(name))
            {
                Assert.False(second.IsAcquired);
            }

            using (var stillBusy = new ProcessInstanceLease(name))
            {
                Assert.False(stillBusy.IsAcquired);
            }
        }

        using var afterRelease = new ProcessInstanceLease(name);
        Assert.True(afterRelease.IsAcquired);
    }

    [Fact]
    public async Task ControlPipe_TransmitsNewServiceLogEntries()
    {
        string pipeName = "RdpConrol.Test." + Guid.NewGuid().ToString("N");
        var log = new ServiceLogBuffer();
        var handler = new FakeControlHandler(log);

        using var server = new ControlPipeServer(handler, CreateCurrentUserPipeSecurity(), pipeName);
        var client = new ControlPipeClient(pipeName);

        log.AddLine("first service event");
        log.AddLine("second service event");

        ControlResponse first = await client.SendAsync(
            new ControlRequest
            {
                Action = ControlProtocol.ActionGetSnapshot,
                SinceLogSequence = 0
            },
            TimeSpan.FromSeconds(3),
            TimeSpan.FromSeconds(3));

        Assert.True(first.Success);
        Assert.Equal(
            new[] { "first service event", "second service event" },
            first.Snapshot!.LogEntries.Select(entry => entry.Message));
        Assert.Equal(2, first.Snapshot.LastLogSequence);

        log.AddLine("third service event");

        ControlResponse second = await client.SendAsync(
            new ControlRequest
            {
                Action = ControlProtocol.ActionGetSnapshot,
                SinceLogSequence = first.Snapshot.LastLogSequence
            },
            TimeSpan.FromSeconds(3),
            TimeSpan.FromSeconds(3));

        Assert.True(second.Success);
        Assert.Equal(
            new[] { "third service event" },
            second.Snapshot!.LogEntries.Select(entry => entry.Message));
        Assert.Equal(3, second.Snapshot.LastLogSequence);
    }

    private static PipeSecurity CreateCurrentUserPipeSecurity()
    {
        SecurityIdentifier? user = WindowsIdentity.GetCurrent().User;
        Assert.NotNull(user);

        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            user!,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        return security;
    }

    private sealed class FakeControlHandler : IControlHandler
    {
        public FakeControlHandler(ServiceLogBuffer log)
        {
            Log = log;
        }

        public ServiceLogBuffer Log { get; }
        public ControlRequest? LastRequest { get; private set; }

        public ControlResponse HandleRequest(ControlRequest request)
        {
            LastRequest = request;
            var (logEntries, lastLogSequence) = Log.GetSince(request.SinceLogSequence);
            return new ControlResponse
            {
                Success = true,
                Snapshot = new MonitorSnapshot
                {
                    SessionId = Guid.NewGuid(),
                    Settings = new AppSettings(),
                    IncludesDetails = request.IncludeDetails,
                    LogEntries = logEntries,
                    LastLogSequence = lastLogSequence,
                    IpTotalCount = 1,
                    IpStatistics = new[]
                    {
                        new IpFailureStatDto
                        {
                            Ip = "203.0.113.5",
                            Count = 2,
                            LastAttempt = DateTime.Now
                        }
                    }
                }
            };
        }
    }
}
