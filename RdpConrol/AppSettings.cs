namespace RdpMonitorApp
{
    public class AppSettings
    {
        public RdpMonitorConfig RdpMonitor { get; set; } = new();
        public LoggingConfig Logging { get; set; } = new();
    }

    public class RdpMonitorConfig
    {
        public string[] WhiteList { get; set; } = Array.Empty<string>();
        public int FailThreshold { get; set; } = 5;
        public int WindowMinutes { get; set; } = 5;
        public int ShutdownDelaySeconds { get; set; } = 10;
        public string ActionType { get; set; } = "Shutdown"; // "Shutdown" или "NetworkDisable"
        public string NetworkAdapterName { get; set; } = "";
    }

    public class LoggingConfig
    {
        public bool Enabled { get; set; } = true;
        public string LogDirectory { get; set; } = ""; // если пусто – будет папка Logs в каталоге программы
        public string FilePrefix { get; set; } = "RdpMonitor";
    }
}