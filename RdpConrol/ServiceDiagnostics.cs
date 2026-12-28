using System.IO;

namespace RdpMonitorApp
{
    /// <summary>
    /// Аварийный журнал запуска службы: нужен, если она не смогла стартовать
    /// до появления файлового логгера и IPC.
    /// </summary>
    internal static class ServiceDiagnostics
    {
        public static readonly string ErrorLogPath = ResolveErrorLogPath();

        public static void Write(string message)
        {
            try
            {
                string? directory = Path.GetDirectoryName(ErrorLogPath);
                if (!string.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);

                File.AppendAllText(
                    ErrorLogPath,
                    $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}{Environment.NewLine}");
            }
            catch (Exception)
            {
                // Аварийный журнал не должен мешать остановке службы.
            }
        }

        private static string ResolveErrorLogPath()
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(root))
                root = AppContext.BaseDirectory;
            return Path.Combine(root, "RdpConrol", "service-errors.log");
        }
    }
}
