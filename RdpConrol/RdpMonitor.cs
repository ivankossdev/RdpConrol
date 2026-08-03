using System;
using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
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

        public RdpMonitor(AppSettings settings)
        {
            var cfg = settings.RdpMonitor;
            _actionType = cfg.ActionType ?? "Shutdown";
            _networkAdapterName = cfg.NetworkAdapterName ?? "";
            _shutdownDelay = cfg.ShutdownDelaySeconds;

            _localIpAddress = NetworkAdapterHelper.GetAdapterIpAddress(_networkAdapterName);

            _failCounter = new FailCounter(cfg.FailThreshold, cfg.WindowMinutes, cfg.WhiteList);
            _failCounter.OnThresholdReached += ip =>
            {
                Console.ForegroundColor = ConsoleColor.Magenta;
                Console.WriteLine($"\n🚨 Достигнут порог для IP {ip} – выполняем действие: {_actionType}");
                Console.ResetColor();

                if (_actionType.Equals("NetworkDisable", StringComparison.OrdinalIgnoreCase))
                {
                    bool success = ShutdownHelper.DisableNetwork(_networkAdapterName);
                    if (success)
                        _networkDisabled = true;
                    else
                    {
                        Console.WriteLine("Не удалось отключить сеть. Возможно, имя адаптера указано неверно.");
                        Console.WriteLine("Для просмотра доступных адаптеров запустите программу с параметром --list");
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

            // Извлекаем IP клиента (теперь должно работать)
            string ip = GetClientIpFromEvent(record);
            string user = GetDataFromEvent(record, "TargetUserName");
            string logonTypeStr = GetDataFromEvent(record, "LogonType");
            string workstation = GetDataFromEvent(record, "WorkstationName");

            // Если ip всё ещё пустой или локальный, помечаем как LOCAL
            if (string.IsNullOrEmpty(ip) || ip == "-" || ip == "127.0.0.1" || ip == "::1" || ip == "LOCAL")
                ip = "LOCAL";

            if (eventId == 4624) // Успешный вход
            {
                if (int.TryParse(logonTypeStr, out int logonType) && logonType == 10)
                {
                    LogSuccess(user, ip, workstation);
                    if (_networkDisabled && ip == "LOCAL")
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine($"🔄 Обнаружен локальный успешный вход – восстанавливаем сеть.");
                        Console.ResetColor();
                        bool success = ShutdownHelper.EnableNetwork(_networkAdapterName);
                        if (success)
                            _networkDisabled = false;
                    }
                    _failCounter.ResetForIp(ip);
                }
            }
            else if (eventId == 4625) // Неудачный вход
            {
                LogFailure(user, ip, workstation);
                _failCounter.RegisterFail(ip);
            }
        }

        private string GetClientIpFromEvent(EventRecord record)
        {
            // Сначала пробуем IpAddress (наиболее вероятно)
            string ip = GetDataFromEvent(record, "IpAddress");
            if (!string.IsNullOrEmpty(ip) && ip != "-" && ip != "127.0.0.1" && ip != "::1")
                return ip;

            // Если нет, пробуем другие поля
            string[] fields = { "ClientAddress", "CallerAddress", "RemoteAddress", "SourceAddress" };
            foreach (var field in fields)
            {
                string value = GetDataFromEvent(record, field);
                if (!string.IsNullOrEmpty(value) && value != "-" && value != "127.0.0.1" && value != "::1")
                {
                    if (IPAddress.TryParse(value, out _))
                        return value;
                    return value; // может быть имя компьютера
                }
            }
            // В крайнем случае – WorkstationName
            string ws = GetDataFromEvent(record, "WorkstationName");
            if (!string.IsNullOrEmpty(ws) && ws != "-")
                return ws;

            return "LOCAL";
        }

        private void LogSuccess(string user, string ip, string workstation)
        {
            string localInfo = string.IsNullOrEmpty(_localIpAddress) ? "" : $" → {_localIpAddress}";
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] ✅ УСПЕШНЫЙ ВХОД  | Пользователь: {user,-20} | IP: {ip,-15} | Рабочая станция: {workstation}{localInfo}");
            Console.ResetColor();
        }

        private void LogFailure(string user, string ip, string workstation)
        {
            string localInfo = string.IsNullOrEmpty(_localIpAddress) ? "" : $" → {_localIpAddress}";
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] ❌ НЕУДАЧНАЯ ПОПЫТКА | Пользователь: {user,-20} | IP: {ip,-15} | Рабочая станция: {workstation}{localInfo}");
            Console.ResetColor();
        }

        private string GetDataFromEvent(EventRecord record, string dataName)
        {
            try
            {
                string xml = record.ToXml();
                // Поддерживаем как одинарные, так и двойные кавычки
                string pattern = $@"<Data Name\s*=\s*[""']{dataName}[""']\s*>(.*?)</Data>";
                var match = Regex.Match(xml, pattern, RegexOptions.IgnoreCase | RegexOptions.Singleline);
                if (match.Success)
                {
                    string value = match.Groups[1].Value.Trim();
                    return string.IsNullOrEmpty(value) ? "-" : value;
                }
                return "-";
            }
            catch { return "-"; }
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