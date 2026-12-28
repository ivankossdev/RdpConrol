using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;

namespace RdpMonitorApp
{
    public class RdpMonitor : IDisposable
    {
        private readonly EventLogWatcher _watcher;
        private readonly FailCounter _failCounter;
        private readonly RdpActionType _actionType;
        private readonly string _networkAdapterName;
        private readonly int _shutdownDelay;
        private readonly string? _localIpAddress;
        private readonly EventLogger? _logger;
        private readonly HashSet<int> _failureLogonTypes;
        private readonly HashSet<int> _successLogonTypes;
        private readonly object _actionLock = new();
        private bool _networkDisabled;
        private bool _shutdownScheduled;
        private bool _disposed;

        public RdpMonitor(AppSettings settings, EventLogger? logger = null)
        {
            ArgumentNullException.ThrowIfNull(settings);
            var cfg = settings.RdpMonitor;

            if (!AppSettings.TryParseActionType(cfg.ActionType, out _actionType))
            {
                throw new InvalidOperationException(
                    $"Недопустимое значение ActionType: \"{cfg.ActionType}\". " +
                    $"Допустимо: {nameof(RdpActionType.NetworkDisable)} или {nameof(RdpActionType.Shutdown)}.");
            }

            _networkAdapterName = cfg.NetworkAdapterName ?? "";
            _shutdownDelay = cfg.ShutdownDelaySeconds;
            _logger = logger;
            _failureLogonTypes = new HashSet<int>(cfg.FailureLogonTypes ?? new[] { 3, 10 });
            _successLogonTypes = new HashSet<int>(cfg.SuccessLogonTypes ?? new[] { 2, 7, 10, 11 });
            _localIpAddress = NetworkAdapterHelper.GetAdapterIpAddress(_networkAdapterName);

            _networkDisabled = MonitorStateStore.IsNetworkDisabled();
            if (_networkDisabled)
            {
                Console.WriteLine("Обнаружено сохранённое состояние: сеть была отключена. " +
                                  "Она будет включена при следующем успешном интерактивном входе.");
                _logger?.Log("Обнаружено сохранённое состояние: сеть была отключена.");
            }

            _failCounter = new FailCounter(cfg.FailThreshold, cfg.WindowMinutes, cfg.WhiteList);

            string query = "*[System[(EventID=4625 or EventID=4624)]]";
            var eventQuery = new EventLogQuery("Security", PathType.LogName, query)
            {
                ReverseDirection = false
            };
            _watcher = new EventLogWatcher(eventQuery);
            _watcher.EventRecordWritten += OnEventRecordWritten;
        }

        public void Start() => _watcher.Enabled = true;

        public void Stop()
        {
            if (_disposed)
                return;

            try
            {
                _watcher.Enabled = false;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка остановки монитора: {ex.Message}");
            }
        }

        private void OnEventRecordWritten(object? sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                if (e.EventException != null)
                {
                    string message = $"Ошибка чтения журнала событий: {e.EventException.Message}";
                    Console.Error.WriteLine(message);
                    _logger?.Log(message);
                    return;
                }

                using var record = e.EventRecord;
                if (record == null)
                    return;

                long eventId = record.Id;
                if (eventId != 4624 && eventId != 4625)
                    return;

                var data = EventLogParser.GetEventData(record);
                string ip = GetClientIp(data);
                string user = GetValue(data, "TargetUserName");
                string workstation = GetValue(data, "WorkstationName");

                if (!int.TryParse(GetValue(data, "LogonType"), out int logonType))
                    return;

                if (eventId == 4624)
                    HandleSuccess(user, ip, workstation, logonType);
                else
                    HandleFailure(user, ip, workstation, logonType);
            }
            catch (Exception ex)
            {
                string message = $"Ошибка обработки события: {ex.Message}";
                Console.Error.WriteLine(message);
                _logger?.Log(message);
            }
        }

        private static string GetValue(IReadOnlyDictionary<string, string> data, string name)
        {
            if (data.TryGetValue(name, out string? value) && !string.IsNullOrWhiteSpace(value))
                return value;
            return "-";
        }

        private static string GetClientIp(IReadOnlyDictionary<string, string> data)
            => IpMatcher.Normalize(GetValue(data, "IpAddress"));

        private void HandleSuccess(string user, string ip, string workstation, int logonType)
        {
            if (!_successLogonTypes.Contains(logonType))
                return;

            LogSuccess(user, ip, workstation, logonType.ToString());

            _failCounter.ResetForIp(ip);

            if (_networkDisabled)
                RestoreNetwork(user, ip);
        }

        private void HandleFailure(string user, string ip, string workstation, int logonType)
        {
            if (!_failureLogonTypes.Contains(logonType))
                return;

            LogFailure(user, ip, workstation, logonType.ToString());

            if (_failCounter.RegisterFail(ip))
                HandleThresholdReached(ip);
        }

        private void HandleThresholdReached(string ip)
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine($"\n🚨 Достигнут порог для IP {ip} – выполняем действие: {_actionType}");
            Console.ResetColor();
            _logger?.Log($"🚨 ПОРОГ ДОСТИГНУТ для IP {ip} – действие: {_actionType}");

            lock (_actionLock)
            {
                if (_actionType == RdpActionType.NetworkDisable)
                {
                    if (_networkDisabled)
                    {
                        Console.WriteLine("Сеть уже отключена, повторное действие не выполняется.");
                        return;
                    }

                    bool success = ShutdownHelper.DisableNetwork(_networkAdapterName);
                    if (success)
                    {
                        _networkDisabled = true;
                        MonitorStateStore.SetNetworkDisabled(true);
                    }
                    else
                    {
                        Console.WriteLine("Не удалось отключить сеть. Возможно, имя адаптера указано неверно.");
                        Console.WriteLine("Для просмотра доступных адаптеров запустите программу с параметром --list");
                        _logger?.Log("❌ Ошибка отключения сети: адаптер не найден или неверное имя.");
                    }
                }
                else
                {
                    if (_shutdownScheduled)
                    {
                        Console.WriteLine("Выключение уже запланировано, повторное действие не выполняется.");
                        return;
                    }

                    _shutdownScheduled = ShutdownHelper.Shutdown(_shutdownDelay);
                    if (!_shutdownScheduled)
                        _logger?.Log("❌ Ошибка выполнения команды выключения.");
                }
            }
        }

        private void RestoreNetwork(string user, string ip)
        {
            lock (_actionLock)
            {
                if (!_networkDisabled)
                    return;

                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine($"🔄 Обнаружен успешный интерактивный вход ({ip}) – восстанавливаем сеть.");
                Console.ResetColor();
                _logger?.Log($"🔄 Восстановление сети после успешного входа (пользователь {user}, IP {ip})");

                bool success = ShutdownHelper.EnableNetwork(_networkAdapterName);
                if (success)
                {
                    _networkDisabled = false;
                    MonitorStateStore.SetNetworkDisabled(false);
                    _logger?.Log("✅ Сеть восстановлена.");
                }
                else
                {
                    Console.WriteLine("Не удалось восстановить сеть. Попробуйте позже или восстановите адаптер вручную.");
                    _logger?.Log("❌ Ошибка восстановления сети.");
                }
            }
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

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            _watcher.EventRecordWritten -= OnEventRecordWritten;
            _watcher.Dispose();
        }
    }
}
