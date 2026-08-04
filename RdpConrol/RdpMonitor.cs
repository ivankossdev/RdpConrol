using System;
using System.Diagnostics.Eventing.Reader;
using System.Net;

namespace RdpMonitorApp
{
    public class RdpMonitor : IDisposable
    {
        private readonly EventLogWatcher _watcher;
        private readonly FailCounter _failCounter;
        private readonly string _actionType;
        private readonly string _networkAdapterName;
        private readonly int _shutdownDelay;
        private bool _networkDisabled = false;
        private readonly string _localIpAddress;
        private readonly EventLogger _logger;
        private bool _firstEvent = true; // для отладки

        public RdpMonitor(AppSettings settings, EventLogger logger = null)
        {
            var cfg = settings.RdpMonitor;
            _actionType = cfg.ActionType ?? "Shutdown";
            _networkAdapterName = cfg.NetworkAdapterName ?? "";
            _shutdownDelay = cfg.ShutdownDelaySeconds;
            _logger = logger;

            _localIpAddress = NetworkAdapterHelper.GetAdapterIpAddress(_networkAdapterName);

            _failCounter = new FailCounter(cfg.FailThreshold, cfg.WindowMinutes, cfg.WhiteList);
            _failCounter.OnThresholdReached += ip =>
            {
                Console.ForegroundColor = ConsoleColor.Magenta;
                Console.WriteLine($"\n🚨 Достигнут порог для IP {ip} – выполняем действие: {_actionType}");
                Console.ResetColor();
                _logger?.Log($"🚨 ПОРОГ ДОСТИГНУТ для IP {ip} – действие: {_actionType}");

                if (_actionType.Equals("NetworkDisable", StringComparison.OrdinalIgnoreCase))
                {
                    bool success = ShutdownHelper.DisableNetwork(_networkAdapterName);
                    if (success)
                        _networkDisabled = true;
                    else
                    {
                        Console.WriteLine("Не удалось отключить сеть. Возможно, имя адаптера указано неверно.");
                        Console.WriteLine("Для просмотра доступных адаптеров запустите программу с параметром --list");
                        _logger?.Log("❌ Ошибка отключения сети: адаптер не найден или неверное имя.");
                    }
                }
                else
                {
                    ShutdownHelper.Shutdown(_shutdownDelay);
                }
            };

            string query = "*[System[(EventID=4625 or EventID=4624)]]";
            EventLogQuery eventQuery = new EventLogQuery("Security", PathType.LogName, query);
            eventQuery.ReverseDirection = false;
            _watcher = new EventLogWatcher(eventQuery);
            _watcher.EventRecordWritten += OnEventRecordWritten;
        }

        public void Start() => _watcher.Enabled = true;
        public void Stop() => _watcher.Enabled = false;

        private void OnEventRecordWritten(object sender, EventRecordWrittenEventArgs e)
        {
            if (e.EventRecord == null) return;

            var record = e.EventRecord;
            long eventId = record.Id;

            // Отладка: первый раз выводим XML (можно убрать позже)
            //if (_firstEvent && eventId == 4625)
            //{
            //    _firstEvent = false;
            //    Console.ForegroundColor = ConsoleColor.DarkYellow;
            //    Console.WriteLine("\n[DEBUG] Первое событие 4625. XML:");
            //    Console.WriteLine(record.ToXml());
            //    Console.ResetColor();
            //}

            string ip = GetClientIpFromEvent(record);
            string user = EventLogParser.GetDataFromEvent(record, "TargetUserName");
            string logonTypeStr = EventLogParser.GetDataFromEvent(record, "LogonType");
            string workstation = EventLogParser.GetDataFromEvent(record, "WorkstationName");

            if (string.IsNullOrEmpty(ip) || ip == "-" || ip == "127.0.0.1" || ip == "::1" || ip == "LOCAL")
                ip = "LOCAL";

            if (eventId == 4624) // Успешный вход
            {
                // Убираем фильтр по LogonType, чтобы видеть все успешные RDP-события
                // (но мы можем проверять, что это не системные службы, например, LogonType=5)
                // Показываем все, кроме, возможно, LogonType=5 (службы) – на ваше усмотрение
                // Показываем все успешные входы с IP (не локальные)
                if (ip != "LOCAL" && !string.IsNullOrEmpty(user) && user != "-")
                {
                    LogSuccess(user, ip, workstation, logonTypeStr);
                    if (_networkDisabled && ip == "LOCAL")
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine($"🔄 Обнаружен локальный успешный вход – восстанавливаем сеть.");
                        Console.ResetColor();
                        _logger?.Log($"🔄 Восстановление сети после локального успешного входа (пользователь {user})");
                        bool success = ShutdownHelper.EnableNetwork(_networkAdapterName);
                        if (success)
                            _networkDisabled = false;
                    }
                    _failCounter.ResetForIp(ip);
                }
                else
                {
                    // Локальные входы или системные события – можно логировать отдельно, если нужно
                    // Например, для отладки:
                    // Console.WriteLine($"[DEBUG] Пропущено успешное событие (IP={ip}, LogonType={logonTypeStr})");
                }
            }
            else if (eventId == 4625) // Неудачный вход
            {
                LogFailure(user, ip, workstation, logonTypeStr);
                _failCounter.RegisterFail(ip);
            }
        }

        private string GetClientIpFromEvent(EventRecord record)
        {
            string ip = EventLogParser.GetDataFromEvent(record, "IpAddress");
            if (!string.IsNullOrEmpty(ip) && ip != "-" && ip != "127.0.0.1" && ip != "::1")
                return ip;

            string[] fields = { "ClientAddress", "CallerAddress", "RemoteAddress", "SourceAddress" };
            foreach (var field in fields)
            {
                string value = EventLogParser.GetDataFromEvent(record, field);
                if (!string.IsNullOrEmpty(value) && value != "-" && value != "127.0.0.1" && value != "::1")
                {
                    if (IPAddress.TryParse(value, out _))
                        return value;
                    return value;
                }
            }
            string ws = EventLogParser.GetDataFromEvent(record, "WorkstationName");
            if (!string.IsNullOrEmpty(ws) && ws != "-")
                return ws;

            return "LOCAL";
        }

        private void LogSuccess(string user, string ip, string workstation, string logonType)
        {
            string localInfo = string.IsNullOrEmpty(_localIpAddress) ? "" : $" → {_localIpAddress}";
            string message = $"✅ УСПЕШНЫЙ ВХОД | Пользователь: {user,-20} | IP: {ip,-15} | Рабочая станция: {workstation} | LogonType: {logonType}{localInfo}";
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {message}");
            Console.ResetColor();
            _logger?.Log(message);
        }

        private void LogFailure(string user, string ip, string workstation, string logonType)
        {
            string localInfo = string.IsNullOrEmpty(_localIpAddress) ? "" : $" → {_localIpAddress}";
            string message = $"❌ НЕУДАЧНАЯ ПОПЫТКА | Пользователь: {user,-20} | IP: {ip,-15} | Рабочая станция: {workstation} | LogonType: {logonType}{localInfo}";
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {message}");
            Console.ResetColor();
            _logger?.Log(message);
        }

        public void PrintStatistics()
        {
            var stats = _failCounter.GetStatistics();
            if (stats.Count == 0)
            {
                Console.WriteLine("Нет неудачных попыток в текущем окне.");
                return;
            }

            Console.WriteLine("\nТекущие неудачные попытки входа (в пределах окна):");
            Console.WriteLine(new string('-', 60));
            Console.WriteLine($"{"IP-адрес",-25} {"Попыток",-10} {"Последняя попытка"}");
            Console.WriteLine(new string('-', 60));

            foreach (var kvp in stats)
            {
                bool isWhite = _failCounter.IsWhiteListed(kvp.Key);
                string marker = isWhite ? " (белый)" : "";
                Console.WriteLine($"{kvp.Key,-25} {kvp.Value.Count,-10} {kvp.Value.LastAttempt:HH:mm:ss}{marker}");
            }
            Console.WriteLine(new string('-', 60) + "\n");
        }

        public void Dispose() => _watcher?.Dispose();
    }
}