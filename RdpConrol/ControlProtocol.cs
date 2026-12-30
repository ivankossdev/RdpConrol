using System.Text.Encodings.Web;
using System.Text.Json;

namespace RdpMonitorApp
{
    internal static class ControlProtocol
    {
        public const string ServiceName = "RdpConrol";
        public const string PipeName = "RdpConrol.Control.v1";
        public const string ServiceInstanceLeaseName = @"Global\RdpConrol.Service.SingleInstance";

        public const string ActionGetSnapshot = "GetSnapshot";
        public const string ActionUpdateSettings = "UpdateSettings";
        public const string ActionUnblockIp = "UnblockIp";
        public const string ActionRefreshHealth = "RefreshHealth";

        public static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };
    }

    internal interface IControlHandler
    {
        ServiceLogBuffer Log { get; }
        ControlResponse HandleRequest(ControlRequest request);
    }

    internal sealed class ControlRequest
    {
        public string Action { get; set; } = "";
        public long SinceLogSequence { get; set; }
        public long SinceAlertSequence { get; set; }
        public bool IncludeDetails { get; set; }
        public AppSettings? Settings { get; set; }
        public string? Ip { get; set; }
    }

    internal sealed class ControlResponse
    {
        public bool Success { get; set; }
        public string? Error { get; set; }
        public MonitorSnapshot? Snapshot { get; set; }
    }

    internal sealed class MonitorSnapshot
    {
        public Guid SessionId { get; set; }
        public AppSettings Settings { get; set; } = new();
        public bool MonitoringActive { get; set; }
        public string? MonitoringError { get; set; }
        public bool IsNetworkDisabled { get; set; }
        public FirewallHealthDto FirewallHealth { get; set; } = new();
        public string LogDirectory { get; set; } = "";
        public DateTime ServerTimeUtc { get; set; }

        public bool IncludesDetails { get; set; }
        public IpFailureStatDto[] IpStatistics { get; set; } = Array.Empty<IpFailureStatDto>();
        public int IpTotalCount { get; set; }
        public UserFailureStatDto[] UserStatistics { get; set; } = Array.Empty<UserFailureStatDto>();
        public int UserTotalCount { get; set; }
        public BlockedIpDto[] BlockedIps { get; set; } = Array.Empty<BlockedIpDto>();
        public int BlockedTotalCount { get; set; }

        public LogLine[] LogEntries { get; set; } = Array.Empty<LogLine>();
        public long LastLogSequence { get; set; }
        public AlertLine[] Alerts { get; set; } = Array.Empty<AlertLine>();
        public long LastAlertSequence { get; set; }
    }

    internal sealed class IpFailureStatDto
    {
        public string Ip { get; set; } = "";
        public int Count { get; set; }
        public DateTime LastAttempt { get; set; }
        public bool WhiteListed { get; set; }
    }

    internal sealed class UserFailureStatDto
    {
        public string User { get; set; } = "";
        public string Ip { get; set; } = "";
        public int Count { get; set; }
        public DateTime LastAttempt { get; set; }
        public string Reason { get; set; } = "";
    }

    internal sealed class BlockedIpDto
    {
        public string Ip { get; set; } = "";
        public DateTime BlockedUntilUtc { get; set; }
    }

    internal sealed class FirewallHealthDto
    {
        public bool IsEffective { get; set; }
        public string Summary { get; set; } = "";
        public string[] Problems { get; set; } = Array.Empty<string>();
    }

    internal sealed class LogLine
    {
        public long Sequence { get; set; }
        public DateTime Timestamp { get; set; }
        public string Message { get; set; } = "";
    }

    internal sealed class AlertLine
    {
        public long Sequence { get; set; }
        public DateTime Timestamp { get; set; }
        public string Message { get; set; } = "";
    }
}
