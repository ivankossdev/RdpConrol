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
                }
                Console.WriteLine("При успешном локальном входе сеть будет автоматически восстановлена.");
            }

            Console.WriteLine("Локальные попытки входа (IP LOCAL) ТАКЖЕ учитываются для счётчика.");

            using var monitor = new RdpMonitor(settings);
            monitor.Start();

            Console.WriteLine("\nМониторинг запущен. Нажмите Enter для выхода...");
            Console.ReadLine();

            monitor.Stop();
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