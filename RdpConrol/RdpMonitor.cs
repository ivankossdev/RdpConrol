using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Threading;
using System.Threading.Tasks;

namespace RdpMonitorApp
{
    public class RdpMonitor : IDisposable
    {
        private readonly EventLogWatcher? _watcher;
        private readonly FailCounter _failCounter;
        private readonly RdpActionType _actionType;
        private readonly string _networkAdapterName;
        private readonly int _shutdownDelay;
        private readonly int _blockDurationMinutes;
        private readonly int _successAlertWindowMinutes;
        private readonly IRdpSystemActions _actions;
        private readonly string? _localIpAddress;
        private readonly EventLogger? _logger;
        private readonly HashSet<int> _failureLogonTypes;
        private readonly HashSet<int> _successLogonTypes;
        private readonly object _actionLock = new();
        private readonly BlockingCollection<Action> _actionQueue = new();
        private readonly Task _actionWorker;
        private volatile bool _networkDisabled;
        private bool _shutdownScheduled;
        private bool _disposed;

        public event Action<string>? AlertRaised;

        public RdpMonitor(AppSettings settings, EventLogger? logger = null, FirewallBlocker? firewallBlocker = null)
            : this(settings, logger, new RdpSystemActions(firewallBlocker ?? new FirewallBlocker()), attachWatcher: true)
        {
        }

        internal RdpMonitor(
            AppSettings settings,
            EventLogger? logger,
            IRdpSystemActions systemActions,
            bool attachWatcher)
        {
            ArgumentNullException.ThrowIfNull(settings);
            ArgumentNullException.ThrowIfNull(systemActions);
            var cfg = settings.RdpMonitor;

            if (!AppSettings.TryParseActionType(cfg.ActionType, out _actionType))
            {
                throw new InvalidOperationException(
                    $"Недопустимое значение ActionType: \"{cfg.ActionType}\". " +
                    $"Допустимо: {nameof(RdpActionType.FirewallBlock)}, {nameof(RdpActionType.AlertOnly)}, " +
                    $"{nameof(RdpActionType.NetworkDisable)} или {nameof(RdpActionType.Shutdown)}.");
            }

            _networkAdapterName = cfg.NetworkAdapterName ?? "";
            _shutdownDelay = cfg.ShutdownDelaySeconds;
            _blockDurationMinutes = Math.Clamp(cfg.BlockDurationMinutes, 1, 525600);
            _successAlertWindowMinutes = Math.Clamp(cfg.SuccessAlertWindowMinutes, 1, 525600);
            _actions = systemActions;
            _logger = logger;
            _failureLogonTypes = new HashSet<int>(cfg.FailureLogonTypes ?? new[] { 3, 10 });
            _successLogonTypes = new HashSet<int>(cfg.SuccessLogonTypes ?? new[] { 2, 7, 10, 11 });
            _localIpAddress = NetworkAdapterHelper.GetAdapterIpAddress(_networkAdapterName);

            _networkDisabled = _actions.IsNetworkDisabled;
            if (_networkDisabled)
            {
                Console.WriteLine("Обнаружено сохранённое состояние: сеть была отключена. " +
                                  "Она будет включена при следующем успешном интерактивном входе.");
                _logger?.Log("Обнаружено сохранённое состояние: сеть была отключена.");
            }

            _failCounter = new FailCounter(cfg.FailThreshold, cfg.WindowMinutes, cfg.WhiteList, _successAlertWindowMinutes);

            if (attachWatcher)
            {
                string query = "*[System[(EventID=4625 or EventID=4624)]]";
                var eventQuery = new EventLogQuery("Security", PathType.LogName, query)
                {
                    ReverseDirection = false
                };
                var watcher = new EventLogWatcher(eventQuery);
                watcher.EventRecordWritten += OnEventRecordWritten;
                _watcher = watcher;
            }

            _actionWorker = Task.Factory.StartNew(
                ProcessActionQueue,
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
        }

        public void Start()
        {
            if (_watcher != null)
                _watcher.Enabled = true;
        }

        public bool IsNetworkDisabled => _networkDisabled;

        public bool IsWhiteListed(string ip) => _failCounter.IsWhiteListed(ip);

        public Dictionary<string, (int Count, DateTime LastAttempt)> GetStatistics() => _failCounter.GetStatistics();

        public IReadOnlyList<UserFailureStat> GetUserStatistics() => _failCounter.GetUserStatistics();

        public void Stop()
        {
            if (_disposed)
                return;

            if (_watcher == null)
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
                ProcessEventData(eventId, data);
            }
            catch (Exception ex)
            {
                string message = $"Ошибка обработки события: {ex.Message}";
                Console.Error.WriteLine(message);
                _logger?.Log(message);
            }
        }

        /// <summary>
        /// Обрабатывает уже разобранные поля события. Вызывается из обработчика
        /// EventLogWatcher и используется в тестах без подключения к журналу Security.
        /// </summary>
        internal void ProcessEventData(long eventId, IReadOnlyDictionary<string, string> data)
        {
            ArgumentNullException.ThrowIfNull(data);
            if (eventId != 4624 && eventId != 4625)
                return;

            string ip = GetClientIp(data);
            string user = FormatAccount(
                GetValue(data, "TargetUserName"),
                GetValue(data, "TargetDomainName"));
            string workstation = GetValue(data, "WorkstationName");

            if (!int.TryParse(GetValue(data, "LogonType"), out int logonType))
                return;

            if (eventId == 4624)
            {
                if (_successLogonTypes.Contains(logonType))
                    HandleSuccess(user, ip, workstation, logonType);
                else if (logonType == 3)
                    HandleNetworkSuccess(user, ip, workstation, logonType);
            }
            else
            {
                string reason = LogonFailureReason.Describe(
                    GetValue(data, "Status"),
                    GetValue(data, "SubStatus"));
                HandleFailure(
                    user,
                    ip,
                    workstation,
                    logonType,
                    reason,
                    GetValue(data, "AuthenticationPackageName"),
                    GetValue(data, "LogonProcessName"),
                    GetValue(data, "ProcessName"));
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

        private static string FormatAccount(string user, string domain)
        {
            if (string.IsNullOrWhiteSpace(user) || user == "-")
                return "-";
            if (string.IsNullOrWhiteSpace(domain) || domain == "-")
                return user;
            return $"{domain}\\{user}";
        }

        private void HandleSuccess(string user, string ip, string workstation, int logonType)
        {
            if (!_successLogonTypes.Contains(logonType))
                return;

            LogSuccess(user, ip, workstation, logonType.ToString());

            string? alert = null;
            int recentFailures = _failCounter.GetRecentFailureCount(ip);
            if (recentFailures >= _failCounter.Threshold)
            {
                string message =
                    $"⚠️ Успешный вход с IP {ip} (пользователь {user}) после серии неудачных попыток " +
                    $"(не менее {recentFailures} за последние {_successAlertWindowMinutes} мин.). Возможен подбор пароля.";
                Console.WriteLine(message);
                _logger?.Log(message);
                alert = message;
            }

            _failCounter.ResetForIp(ip);

            // Восстановление выполняем в очереди: сеть могло отключить действие,
            // которое ещё не успело выполниться, поэтому проверять состояние здесь рано.
            EnqueueAction(() => RestoreNetwork(user, ip));

            if (alert != null)
                RaiseAlert(alert);
        }

        /// <summary>
        /// Успешный сетевой вход (LogonType 3, например SMB) не считается обычным
        /// успешным RDP-входом, но после серии неудач с того же IP заслуживает предупреждения.
        /// </summary>
        private void HandleNetworkSuccess(string user, string ip, string workstation, int logonType)
        {
            int recentFailures = _failCounter.GetRecentFailureCount(ip);
            if (recentFailures < _failCounter.Threshold)
                return;

            string message =
                $"⚠️ Успешный сетевой вход (LogonType {logonType}) с IP {ip} " +
                $"(пользователь {user}, рабочая станция {workstation}) после серии неудачных попыток " +
                $"(не менее {recentFailures} за последние {_successAlertWindowMinutes} мин.). Возможен подбор пароля.";
            Console.WriteLine(message);
            _logger?.Log(message);
            _failCounter.ResetForIp(ip);
            RaiseAlert(message);
        }

        private void HandleFailure(
            string user,
            string ip,
            string workstation,
            int logonType,
            string reason,
            string authPackage,
            string logonProcess,
            string processName)
        {
            if (!_failureLogonTypes.Contains(logonType))
                return;

            LogFailure(user, ip, workstation, logonType.ToString(), reason, authPackage, logonProcess, processName);

            if (_failCounter.RegisterFail(ip, user, reason))
                EnqueueAction(() => HandleThresholdReached(ip));
        }

        private void HandleThresholdReached(string ip)
        {
            Console.WriteLine($"\n🚨 Достигнут порог для IP {ip} – выполняем действие: {_actionType}");
            _logger?.Log($"🚨 ПОРОГ ДОСТИГНУТ для IP {ip} – действие: {_actionType}");

            string? alert = null;

            lock (_actionLock)
            {
                if (_actionType == RdpActionType.NetworkDisable)
                {
                    if (_networkDisabled)
                    {
                        Console.WriteLine("Сеть уже отключена, повторное действие не выполняется.");
                    }
                    else if (_actions.DisableNetwork(_networkAdapterName))
                    {
                        _networkDisabled = true;
                        _actions.SetNetworkDisabled(true);
                        alert = $"IP {ip}: сработала защита, сетевой адаптер отключён.";
                    }
                    else
                    {
                        Console.WriteLine("Не удалось отключить сеть. Возможно, имя адаптера указано неверно.");
                        Console.WriteLine("Для просмотра доступных адаптеров используйте кнопку «Показать адаптеры» в окне программы.");
                        _logger?.Log("❌ Ошибка отключения сети: адаптер не найден или неверное имя.");
                        alert = $"IP {ip}: не удалось отключить сетевой адаптер.";
                    }
                }
                else if (_actionType == RdpActionType.Shutdown)
                {
                    if (_shutdownScheduled)
                    {
                        Console.WriteLine("Выключение уже запланировано, повторное действие не выполняется.");
                    }
                    else
                    {
                        _shutdownScheduled = _actions.Shutdown(_shutdownDelay);
                        if (_shutdownScheduled)
                        {
                            alert = $"IP {ip}: сработала защита, выключение запланировано через {_shutdownDelay} сек.";
                        }
                        else
                        {
                            _logger?.Log("❌ Ошибка выполнения команды выключения.");
                            alert = $"IP {ip}: не удалось запланировать выключение.";
                        }
                    }
                }
                else if (_actionType == RdpActionType.FirewallBlock)
                {
                    if (ip == IpMatcher.Local)
                    {
                        Console.WriteLine("Локальный адрес нельзя заблокировать в Windows Firewall; действие пропущено.");
                        _logger?.Log("Локальный адрес нельзя заблокировать в Windows Firewall; действие пропущено.");
                        alert = $"IP {ip}: локальный адрес нельзя заблокировать в Windows Firewall.";
                    }
                    else if (_actions.BlockIp(ip, TimeSpan.FromMinutes(_blockDurationMinutes), out string blockError))
                    {
                        Console.WriteLine($"⛔ IP {ip} заблокирован в Windows Firewall на {_blockDurationMinutes} мин.");
                        _logger?.Log($"⛔ IP {ip} заблокирован в Windows Firewall на {_blockDurationMinutes} мин.");
                        alert = $"IP {ip}: заблокирован в Windows Firewall на {_blockDurationMinutes} мин.";
                    }
                    else
                    {
                        Console.WriteLine($"Не удалось заблокировать IP {ip}: {blockError}");
                        _logger?.Log($"❌ Не удалось заблокировать IP {ip}: {blockError}");
                        alert = $"IP {ip}: не удалось заблокировать в Windows Firewall: {blockError}";
                    }
                }
                else if (_actionType == RdpActionType.AlertOnly)
                {
                    Console.WriteLine($"Режим AlertOnly: IP {ip} зафиксирован, блокировка не выполняется.");
                    _logger?.Log($"AlertOnly: IP {ip} зафиксирован.");
                    alert = $"IP {ip}: обнаружена попытка подбора пароля (режим только уведомления).";
                }
            }

            if (alert != null)
                RaiseAlert(alert);
        }

        private void RaiseAlert(string message)
        {
            try
            {
                AlertRaised?.Invoke(message);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка обработки уведомления: {ex.Message}");
            }
        }

        private void EnqueueAction(Action action)
        {
            if (_disposed)
                return;

            try
            {
                _actionQueue.Add(action);
            }
            catch (InvalidOperationException)
            {
                // Очередь уже завершается или освобождена (идёт остановка монитора).
            }
        }

        private void ProcessActionQueue()
        {
            foreach (Action action in _actionQueue.GetConsumingEnumerable())
            {
                try
                {
                    action();
                }
                catch (Exception ex)
                {
                    string message = $"Ошибка выполнения защитного действия: {ex.Message}";
                    Console.Error.WriteLine(message);
                    _logger?.Log(message);
                }
            }
        }

        private void RestoreNetwork(string user, string ip)
        {
            lock (_actionLock)
            {
                if (!_networkDisabled)
                    return;

                Console.WriteLine($"🔄 Обнаружен успешный интерактивный вход ({ip}) – восстанавливаем сеть.");
                _logger?.Log($"🔄 Восстановление сети после успешного входа (пользователь {user}, IP {ip})");

                bool success = _actions.EnableNetwork(_networkAdapterName);
                if (success)
                {
                    _networkDisabled = false;
                    _actions.SetNetworkDisabled(false);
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
            string message = $"✅ УСПЕШНЫЙ ВХОД | Пользователь: {user} | IP: {ip} | Рабочая станция: {workstation} | LogonType: {logonType}{localInfo}";
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {message}");
            _logger?.Log(message);
        }

        private void LogFailure(
            string user,
            string ip,
            string workstation,
            string logonType,
            string reason,
            string authPackage,
            string logonProcess,
            string processName)
        {
            string localInfo = string.IsNullOrEmpty(_localIpAddress) ? "" : $" → {_localIpAddress}";
            string message =
                $"❌ НЕУДАЧНАЯ ПОПЫТКА | Пользователь: {user} | IP: {ip} | Рабочая станция: {workstation} | LogonType: {logonType} | " +
                $"Причина: {reason} | Аутентификация: {authPackage} | LogonProcess: {logonProcess} | Процесс: {processName}{localInfo}";
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {message}");
            _logger?.Log(message);
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;

            if (_watcher != null)
            {
                _watcher.EventRecordWritten -= OnEventRecordWritten;
                _watcher.Dispose();
            }

            _actionQueue.CompleteAdding();

            // Даём текущему защитному действию завершиться, но не блокируем
            // закрытие приложения дольше разумного времени.
            bool workerCompleted = false;
            try
            {
                workerCompleted = _actionWorker.Wait(TimeSpan.FromSeconds(30));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка ожидания защитных действий: {ex.Message}");
            }

            // Если обработчик всё ещё выполняет действие, не освобождаем очередь:
            // иначе он получит ObjectDisposedException, завершив текущую операцию.
            if (workerCompleted)
                _actionQueue.Dispose();
        }
    }
}
