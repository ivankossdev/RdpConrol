using System;
using System.IO;
using System.Text.Json;

namespace RdpMonitorApp
{
    class Program
    {
        static void Main(string[] args)
        {
            if (args.Length > 0 && (args[0] == "--list" || args[0] == "-l"))
            {
                NetworkAdapterHelper.PrintNetworkAdapters();
                return;
            }

            Console.Title = "RDP Monitor & Auto-Shutdown";
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("===================================================");
            Console.WriteLine("  RDP Monitor – логирование входов и защита от брута");
            Console.WriteLine("===================================================");
            Console.ResetColor();
            Console.WriteLine("Для работы требуются права администратора.\n");

            var settings = LoadSettings();
            var cfg = settings.RdpMonitor;
            var logCfg = settings.Logging;

            Console.WriteLine($"Порог: {cfg.FailThreshold} попыток за {cfg.WindowMinutes} мин.");
            Console.WriteLine($"Белый список: {string.Join(", ", cfg.WhiteList)}");
            Console.WriteLine($"Действие при срабатывании: {cfg.ActionType}");

            if (cfg.ActionType.Equals("NetworkDisable", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrEmpty(cfg.NetworkAdapterName))
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("ВНИМАНИЕ: NetworkAdapterName не указан – будут отключены ВСЕ активные сетевые адаптеры (кроме loopback).");
                    Console.ResetColor();
                }
                else
                {
                    Console.WriteLine($"Отключаемый адаптер: {cfg.NetworkAdapterName}");
                    string ip = NetworkAdapterHelper.GetAdapterIpAddress(cfg.NetworkAdapterName);
                    if (ip != null)
                        Console.WriteLine($"Локальный IP адаптера: {ip}");
                    else
                        Console.WriteLine($"⚠️ Не удалось определить IP для адаптера {cfg.NetworkAdapterName}");
                }
                Console.WriteLine("При успешном локальном входе сеть будет автоматически восстановлена.");
            }

            Console.WriteLine("Локальные попытки входа (IP LOCAL) ТАКЖЕ учитываются для счётчика.");

            // Создаём логгер, если включён в настройках
            EventLogger logger = null;
            if (logCfg.Enabled)
            {
                string logDir = string.IsNullOrEmpty(logCfg.LogDirectory)
                    ? Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Logs")
                    : logCfg.LogDirectory;
                logger = new EventLogger(logDir, logCfg.FilePrefix);
                Console.WriteLine($"Логирование включено: {Path.Combine(logDir, $"{logCfg.FilePrefix}_YYYY-MM-DD.log")}");
            }

            Console.WriteLine("\nУправление: T – показать статистику, Q – выход.\n");

            using var monitor = new RdpMonitor(settings, logger);
            monitor.Start();

            bool running = true;
            while (running)
            {
                if (Console.KeyAvailable)
                {
                    var key = Console.ReadKey(true).Key;
                    if (key == ConsoleKey.T)
                    {
                        monitor.PrintStatistics();
                    }
                    else if (key == ConsoleKey.Q)
                    {
                        running = false;
                    }
                }
                System.Threading.Thread.Sleep(100);
            }

            monitor.Stop();
            logger?.Dispose();
            Console.WriteLine("Завершено.");
        }

        private static AppSettings LoadSettings()
        {
            string jsonPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "appsettings.json");
            if (!File.Exists(jsonPath))
            {
                Console.WriteLine("Файл appsettings.json не найден, используются настройки по умолчанию.");
                return new AppSettings();
            }

            try
            {
                string json = File.ReadAllText(jsonPath);
                var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                var settings = JsonSerializer.Deserialize<AppSettings>(json, options);
                return settings ?? new AppSettings();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка чтения конфигурации: {ex.Message}");
                return new AppSettings();
            }
        }
    }
}