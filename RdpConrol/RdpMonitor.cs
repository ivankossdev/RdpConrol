using System;
using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;

namespace RdpMonitorApp
{
    public class RdpMonitor : IDisposable
    {
        private readonly EventLogWatcher _watcher;
        private readonly FailCounter _failCounter;
        private readonly string _actionType;
        private readonly string _networkAdapterName;
        private readonly int _shutdownDelay;
        private bool _networkDisabled = false; // флаг, что сеть была отключена

        public RdpMonitor(AppSettings settings)
        {
            var cfg = settings.RdpMonitor;
            _actionType = cfg.ActionType ?? "Shutdown";
            _networkAdapterName = cfg.NetworkAdapterName ?? "";
            _shutdownDelay = cfg.ShutdownDelaySeconds;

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

            string ip = GetDataFromEvent(record, "IpAddress");
            string user = GetDataFromEvent(record, "TargetUserName");
            string logonTypeStr = GetDataFromEvent(record, "LogonType");
            string workstation = GetDataFromEvent(record, "WorkstationName");

            if (string.IsNullOrEmpty(ip) || ip == "-" || ip == "127.0.0.1" || ip == "::1")
                ip = "LOCAL";

            if (eventId == 4624) // Успешный вход
            {
                if (int.TryParse(logonTypeStr, out int logonType) && logonType == 10)
                {
                    LogSuccess(user, ip, workstation);
                    // Если сеть была отключена и это локальный вход – включаем сеть обратно
                    if (_networkDisabled && ip == "LOCAL")
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine($"🔄 Обнаружен локальный успешный вход – восстанавливаем сеть.");
                        Console.ResetColor();
                        bool success = ShutdownHelper.EnableNetwork(_networkAdapterName);
                        if (success)
                            _networkDisabled = false;
                    }
                    // Сбрасываем счётчик для этого IP
                    _failCounter.ResetForIp(ip);
                }
            }
            else if (eventId == 4625) // Неудачный вход
            {
                LogFailure(user, ip, workstation);
                // Регистрируем неудачную попытку (включая LOCAL)
                _failCounter.RegisterFail(ip);
            }
        }

        private void LogSuccess(string user, string ip, string workstation)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] ✅ УСПЕШНЫЙ ВХОД  | Пользователь: {user,-20} | IP: {ip,-15} | Рабочая станция: {workstation}");
            Console.ResetColor();
        }

        private void LogFailure(string user, string ip, string workstation)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] ❌ НЕУДАЧНАЯ ПОПЫТКА | Пользователь: {user,-20} | IP: {ip,-15} | Рабочая станция: {workstation}");
            Console.ResetColor();
        }

        private string GetDataFromEvent(EventRecord record, string dataName)
        {
            try
            {
                string xml = record.ToXml();
                string pattern = $@"<Data Name\s*=\s*""{dataName}""\s*>(.*?)</Data>";
                var match = Regex.Match(xml, pattern, RegexOptions.IgnoreCase | RegexOptions.Singleline);
                return match.Success ? match.Groups[1].Value.Trim() : "-";
            }
            catch { return "-"; }
        }

        public void Dispose() => _watcher?.Dispose();
    }
}