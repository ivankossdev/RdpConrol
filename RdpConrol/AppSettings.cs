namespace RdpMonitorApp
{
    public class AppSettings
    {
        public RdpMonitorConfig RdpMonitor { get; set; } = new();
    }

    public class RdpMonitorConfig
    {
        public string[] WhiteList { get; set; } = Array.Empty<string>();
        public int FailThreshold { get; set; } = 5;
        public int WindowMinutes { get; set; } = 5;
        public int ShutdownDelaySeconds { get; set; } = 10;
    }
}