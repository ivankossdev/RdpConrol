using System;
using System.IO;
using System.Security.Principal;
using System.Text.Json;

namespace RdpMonitorApp
{
    class Program
    {
        static int Main(string[] args)
        {
            if (args.Length > 0 && (args[0] == "--list" || args[0] == "-l"))
            {
                NetworkAdapterHelper.PrintNetworkAdapters();
                return 0;
            }

            if (!OperatingSystem.IsWindows())
            {
                Console.Error.WriteLine("RdpConrol поддерживается только в Windows.");
                return 1;
            }

            if (!IsAdministrator())
            {
                Console.Error.WriteLine("Для работы требуются права администратора. " +
                                        "Запустите программу от имени администратора.");
                return 1;
            }

            try
            {
                Console.Title = "RDP Monitor & Auto-Shutdown";
            }
            catch (IOException)
            {
                // Нет консоли (например, запуск планировщиком) – заголовок не нужен.
            }

            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("===================================================");
            Console.WriteLine("  RDP Monitor – логирование входов и защита от брута");
            Console.WriteLine("===================================================");
            Console.ResetColor();

            AppSettings settings;
            try
            {
                settings = LoadSettings();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка конфигурации: {ex.Message}");
                return 1;
            }

            var cfg = settings.RdpMonitor;
            var logCfg = settings.Logging;

            Console.WriteLine($"Порог: {cfg.FailThreshold} попыток за {cfg.WindowMinutes} мин.");
            Console.WriteLine($"Белый список: {(cfg.WhiteList.Length == 0 ? "(пусто)" : string.Join(", ", cfg.WhiteList))}");
            Console.WriteLine($"Действие при срабатывании: {cfg.ActionType}");
            Console.WriteLine($"Типы неудачных входов: {string.Join(", ", cfg.FailureLogonTypes)}");
            Console.WriteLine($"Типы успешных входов: {string.Join(", ", cfg.SuccessLogonTypes)}");

            if (cfg.ActionType.Equals(nameof(RdpActionType.NetworkDisable), StringComparison.OrdinalIgnoreCase))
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
                    string? ip = NetworkAdapterHelper.GetAdapterIpAddress(cfg.NetworkAdapterName);
                    if (ip != null)
                        Console.WriteLine($"Локальный IP адаптера: {ip}");
                    else
                        Console.WriteLine($"⚠️ Не удалось определить IP для адаптера {cfg.NetworkAdapterName}");
                }

                Console.WriteLine("Сеть будет восстановлена при следующем успешном интерактивном входе (консоль, разблокировка, RDP).");
            }

            Console.WriteLine("Управление: T – показать статистику, Q – выход, Ctrl+C – остановка.");
            if (Console.IsInputRedirected)
                Console.WriteLine("Ввод недоступен (stdin перенаправлен): управление клавишами отключено, остановка – Ctrl+C.");

            Console.WriteLine();

            RdpMonitor? monitor = null;
            EventLogger? logger = null;
            try
            {
                if (logCfg.Enabled)
                {
                    string logDir = string.IsNullOrWhiteSpace(logCfg.LogDirectory)
                        ? EventLogger.DefaultLogDirectory
                        : logCfg.LogDirectory;
                    logger = new EventLogger(logDir, logCfg.FilePrefix);
                    Console.WriteLine($"Логирование включено: {Path.Combine(logDir, $"{logCfg.FilePrefix}_YYYY-MM-DD.log")}");
                }

                monitor = new RdpMonitor(settings, logger);
                monitor.Start();

                bool running = true;
                Console.CancelKeyPress += (_, e) =>
                {
                    e.Cancel = true;
                    Volatile.Write(ref running, false);
                };

                if (Console.IsInputRedirected)
                {
                    while (Volatile.Read(ref running))
                        Thread.Sleep(100);
                }
                else
                {
                    while (Volatile.Read(ref running))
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
                                Volatile.Write(ref running, false);
                            }
                        }

                        Thread.Sleep(100);
                    }
                }

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка запуска монитора: {ex.Message}");
                return 1;
            }
            finally
            {
                try
                {
                    monitor?.Stop();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Ошибка остановки монитора: {ex.Message}");
                }

                monitor?.Dispose();
                logger?.Dispose();
                Console.WriteLine("Завершено.");
            }
        }

        private static bool IsAdministrator()
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static AppSettings LoadSettings()
        {
            string jsonPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "appsettings.json");
            AppSettings settings;

            if (!File.Exists(jsonPath))
            {
                Console.WriteLine("Файл appsettings.json не найден, используются настройки по умолчанию.");
                settings = new AppSettings();
            }
            else
            {
                try
                {
                    string json = File.ReadAllText(jsonPath);
                    var options = new JsonSerializerOptions
                    {
                        PropertyNameCaseInsensitive = true,
                        ReadCommentHandling = JsonCommentHandling.Skip,
                        AllowTrailingCommas = true
                    };
                    settings = JsonSerializer.Deserialize<AppSettings>(json, options)
                               ?? throw new InvalidOperationException("Файл настроек пуст.");
                }
                catch (JsonException ex)
                {
                    throw new InvalidOperationException($"Ошибка разбора {jsonPath}: {ex.Message}", ex);
                }
                catch (IOException ex)
                {
                    throw new InvalidOperationException($"Не удалось прочитать {jsonPath}: {ex.Message}", ex);
                }
            }

            settings.Normalize();
            var errors = settings.Validate();
            if (errors.Count > 0)
                throw new InvalidOperationException("Ошибки конфигурации:\n  - " + string.Join("\n  - ", errors));

            return settings;
        }
    }
}
