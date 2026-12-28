using System;
using System.IO;

namespace RdpMonitorApp
{
    /// <summary>
    /// Хранит признак того, что сеть была отключена этим приложением,
    /// чтобы восстановление работало и после перезапуска программы.
    /// </summary>
    internal static class MonitorStateStore
    {
        private static readonly string StateDirectory = ResolveStateDirectory();
        private static readonly string StateFile = Path.Combine(StateDirectory, "network-disabled.state");

        public static bool IsNetworkDisabled()
        {
            try
            {
                return File.Exists(StateFile);
            }
            catch (Exception)
            {
                return false;
            }
        }

        public static void SetNetworkDisabled(bool disabled)
        {
            try
            {
                if (disabled)
                {
                    Directory.CreateDirectory(StateDirectory);
                    File.WriteAllText(StateFile, DateTime.UtcNow.ToString("O"));
                }
                else if (File.Exists(StateFile))
                {
                    File.Delete(StateFile);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Не удалось сохранить состояние монитора: {ex.Message}");
            }
        }

        private static string ResolveStateDirectory()
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(root))
                root = AppContext.BaseDirectory;
            return Path.Combine(root, "RdpConrol");
        }
    }
}
