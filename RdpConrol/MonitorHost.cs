using System.IO;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;

namespace RdpMonitorApp
{
    /// <summary>
    /// Ядро службы: держит настройки, монитор событий, блокировки firewall
    /// и отдаёт снимок состояния панели управления через IPC.
    /// </summary>
    internal sealed class MonitorHost : IControlHandler, IDisposable
    {
        private const int MaxDisplayedRows = 1_000;

        private readonly ServiceLogBuffer _log;
        private readonly NotificationBuffer _alerts = new();
        private readonly object _stateLock = new();
        private readonly object _updateLock = new();
        private readonly Guid _sessionId = Guid.NewGuid();
        private readonly string _settingsPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        private readonly System.Threading.Timer _cleanupTimer;
        private readonly System.Threading.Timer _healthTimer;

        private FirewallBlocker? _firewallBlocker;
        private RdpMonitor? _monitor;
        private EventLogger? _logger;
        private AppSettings _settings = new();
        private FirewallHealth _firewallHealth = FailedHealth("Проверка Windows Firewall ещё не выполнялась.");
        private bool? _lastHealthEffective;
        private bool _monitoringActive;
        private string? _monitoringError;
        private int _cleanupBusy;
        private int _healthBusy;
        private bool _disposed;

        public MonitorHost(ServiceLogBuffer log)
        {
            ArgumentNullException.ThrowIfNull(log);
            _log = log;
            _cleanupTimer = new System.Threading.Timer(OnCleanupTimer, null, Timeout.Infinite, Timeout.Infinite);
            _healthTimer = new System.Threading.Timer(OnHealthTimer, null, Timeout.Infinite, Timeout.Infinite);
        }

        public ServiceLogBuffer Log => _log;

        public void Start()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(MonitorHost));

            AppSettings settings;
            try
            {
                settings = LoadSettings(out string? notice);
                if (!string.IsNullOrWhiteSpace(notice))
                    Console.WriteLine(notice);
            }
            catch (Exception ex)
            {
                _log.AddLine($"Ошибка загрузки настроек: {ex.Message}");
                throw;
            }

            PrintStartupInfo(settings);

            _firewallBlocker = new FirewallBlocker();
            if (!_firewallBlocker.CleanupOnStartup(out string cleanupError))
                Console.WriteLine($"Предупреждение: не удалось очистить/восстановить правила Windows Firewall: {cleanupError}");

            StartMonitoring(settings);
            RefreshFirewallHealth();

            _cleanupTimer.Change(15_000, 15_000);
            _healthTimer.Change(300_000, 300_000);
        }

        public MonitorSnapshot GetSnapshot(bool includeDetails, long sinceLogSequence, long sinceAlertSequence)
        {
            RdpMonitor? monitor;
            FirewallBlocker? blocker;
            AppSettings settings;
            FirewallHealth health;
            bool active;
            string? error;
            bool networkDisabled;
            string logDirectory;

            lock (_stateLock)
            {
                monitor = _monitor;
                blocker = _firewallBlocker;
                settings = _settings;
                health = _firewallHealth;
                active = _monitoringActive;
                error = _monitoringError;
                networkDisabled = monitor?.IsNetworkDisabled ?? false;
                logDirectory = ResolveLogDirectory(settings);
            }

            var snapshot = new MonitorSnapshot
            {
                SessionId = _sessionId,
                Settings = settings,
                MonitoringActive = active,
                MonitoringError = error,
                IsNetworkDisabled = networkDisabled,
                FirewallHealth = new FirewallHealthDto
                {
                    IsEffective = health.IsEffective,
                    Summary = health.Summary,
                    Problems = health.Problems.ToArray()
                },
                LogDirectory = logDirectory,
                ServerTimeUtc = DateTime.UtcNow,
                IncludesDetails = includeDetails
            };

            if (blocker != null)
            {
                var blocks = blocker.GetBlocks();
                snapshot.BlockedTotalCount = blocks.Count;
                if (includeDetails)
                {
                    snapshot.BlockedIps = blocks
                        .Take(MaxDisplayedRows)
                        .Select(block => new BlockedIpDto
                        {
                            Ip = block.Ip,
                            BlockedUntilUtc = block.BlockedUntilUtc
                        })
                        .ToArray();
                }
            }

            if (includeDetails && monitor != null)
            {
                var stats = monitor.GetStatistics();
                snapshot.IpTotalCount = stats.Count;
                snapshot.IpStatistics = stats
                    .OrderByDescending(kvp => kvp.Value.Count)
                    .ThenBy(kvp => kvp.Key, StringComparer.Ordinal)
                    .Take(MaxDisplayedRows)
                    .Select(kvp => new IpFailureStatDto
                    {
                        Ip = kvp.Key,
                        Count = kvp.Value.Count,
                        LastAttempt = kvp.Value.LastAttempt,
                        WhiteListed = monitor.IsWhiteListed(kvp.Key)
                    })
                    .ToArray();

                var userStats = monitor.GetUserStatistics();
                snapshot.UserTotalCount = userStats.Count;
                snapshot.UserStatistics = userStats
                    .Take(MaxDisplayedRows)
                    .Select(stat => new UserFailureStatDto
                    {
                        User = stat.User,
                        Ip = stat.Ip,
                        Count = stat.Count,
                        LastAttempt = stat.LastAttempt,
                        Reason = stat.Reason
                    })
                    .ToArray();
            }

            (LogLine[] logEntries, long lastLogSequence) = _log.GetSince(sinceLogSequence);
            snapshot.LogEntries = logEntries;
            snapshot.LastLogSequence = lastLogSequence;

            (AlertLine[] alerts, long lastAlertSequence) = _alerts.GetSince(sinceAlertSequence);
            snapshot.Alerts = alerts;
            snapshot.LastAlertSequence = lastAlertSequence;

            return snapshot;
        }

        public ControlResponse HandleRequest(ControlRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);

            try
            {
                switch (request.Action)
                {
                    case ControlProtocol.ActionGetSnapshot:
                        return Success(GetSnapshot(
                            request.IncludeDetails,
                            request.SinceLogSequence,
                            request.SinceAlertSequence));

                    case ControlProtocol.ActionUpdateSettings:
                        UpdateSettings(request.Settings ?? throw new InvalidOperationException("Настройки не переданы."));
                        return Success(GetSnapshot(true, request.SinceLogSequence, request.SinceAlertSequence));

                    case ControlProtocol.ActionUnblockIp:
                        UnblockIp(request.Ip ?? throw new InvalidOperationException("IP-адрес не передан."));
                        return Success(GetSnapshot(true, request.SinceLogSequence, request.SinceAlertSequence));

                    case ControlProtocol.ActionRefreshHealth:
                        RefreshFirewallHealth();
                        return Success(GetSnapshot(
                            request.IncludeDetails,
                            request.SinceLogSequence,
                            request.SinceAlertSequence));

                    default:
                        return Failure($"Неизвестное действие управления: \"{request.Action}\".");
                }
            }
            catch (Exception ex)
            {
                return Failure(ex.Message);
            }
        }

        private static ControlResponse Success(MonitorSnapshot snapshot) => new()
        {
            Success = true,
            Snapshot = snapshot
        };

        private static ControlResponse Failure(string error) => new()
        {
            Success = false,
            Error = error
        };

        private void UpdateSettings(AppSettings newSettings)
        {
            lock (_updateLock)
            {
                newSettings.Normalize();
                List<string> errors = newSettings.Validate();
                if (errors.Count > 0)
                    throw new InvalidOperationException("Ошибки конфигурации:\n  - " + string.Join("\n  - ", errors));

                AppSettings oldSettings;
                lock (_stateLock)
                    oldSettings = _settings;

                string? oldJson;
                try
                {
                    oldJson = File.Exists(_settingsPath) ? File.ReadAllText(_settingsPath) : null;
                }
                catch (Exception ex)
                {
                    throw new InvalidOperationException($"Не удалось прочитать файл настроек: {ex.Message}", ex);
                }

                try
                {
                    SaveSettingsFile(newSettings);
                    StopMonitoring();
                    StartMonitoring(newSettings);
                    RefreshFirewallHealth();
                    Console.WriteLine("✅ Настройки сохранены и применены.");
                }
                catch (Exception ex)
                {
                    TryRestoreSettingsFile(oldJson);

                    try
                    {
                        StopMonitoring();
                    }
                    catch (Exception stopEx)
                    {
                        Console.Error.WriteLine($"Ошибка остановки монитора при откате настроек: {stopEx.Message}");
                    }

                    bool restored = false;
                    try
                    {
                        StartMonitoring(oldSettings);
                        restored = true;
                    }
                    catch (Exception restoreEx)
                    {
                        Console.Error.WriteLine($"Не удалось восстановить прежние настройки: {restoreEx.Message}");
                        lock (_stateLock)
                        {
                            _settings = oldSettings;
                            _monitoringActive = false;
                            _monitoringError = restoreEx.Message;
                        }
                    }

                    throw new InvalidOperationException(
                        $"Не удалось применить настройки: {ex.Message}" +
                        (restored ? "" : " (прежние настройки также не удалось запустить)"), ex);
                }
            }
        }

        private void UnblockIp(string ip)
        {
            FirewallBlocker? blocker;
            lock (_stateLock)
                blocker = _firewallBlocker;

            if (blocker == null)
                throw new InvalidOperationException("Служба ещё не инициализирована.");

            if (!blocker.UnblockIp(ip, out string error))
                throw new InvalidOperationException(error);

            Console.WriteLine($"IP {ip} разблокирован вручную.");
        }

        private FirewallHealth RefreshFirewallHealth()
        {
            FirewallBlocker? blocker;
            lock (_stateLock)
                blocker = _firewallBlocker;

            FirewallHealth health = blocker == null
                ? FailedHealth("Служба ещё не инициализирована.")
                : blocker.GetFirewallHealth();

            bool? previous;
            EventLogger? logger;
            lock (_stateLock)
            {
                previous = _lastHealthEffective;
                _lastHealthEffective = health.IsEffective;
                _firewallHealth = health;
                logger = _logger;
            }

            if (previous != health.IsEffective)
            {
                string message = health.IsEffective
                    ? $"Windows Firewall активен и применяет локальные правила ({health.Summary})."
                    : $"⚠️ Windows Firewall не применяет локальные правила: {health.Summary}";
                Console.WriteLine(message);
                logger?.Log(message);
            }

            return health;
        }

        private void OnCleanupTimer(object? state)
        {
            if (_disposed)
                return;

            if (Interlocked.Exchange(ref _cleanupBusy, 1) != 0)
                return;

            try
            {
                FirewallBlocker? blocker;
                lock (_stateLock)
                    blocker = _firewallBlocker;

                blocker?.RemoveExpiredBlocks();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка снятия истёкших блокировок: {ex.Message}");
            }
            finally
            {
                Interlocked.Exchange(ref _cleanupBusy, 0);
            }
        }

        private void OnHealthTimer(object? state)
        {
            if (_disposed)
                return;

            if (Interlocked.Exchange(ref _healthBusy, 1) != 0)
                return;

            try
            {
                RefreshFirewallHealth();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка проверки Windows Firewall: {ex.Message}");
            }
            finally
            {
                Interlocked.Exchange(ref _healthBusy, 0);
            }
        }

        private void StartMonitoring(AppSettings settings)
        {
            EventLogger? logger = null;
            RdpMonitor? monitor = null;
            try
            {
                if (settings.Logging.Enabled)
                {
                    string logDir = ResolveLogDirectory(settings);
                    logger = new EventLogger(logDir, settings.Logging.FilePrefix);
                    Console.WriteLine($"Логирование включено: {Path.Combine(logDir, $"{settings.Logging.FilePrefix}_YYYY-MM-DD.log")}");
                }

                FirewallBlocker? blocker;
                lock (_stateLock)
                    blocker = _firewallBlocker;
                if (blocker == null)
                    throw new InvalidOperationException("Служба ещё не инициализирована.");

                monitor = new RdpMonitor(settings, logger, blocker);
                monitor.AlertRaised += OnMonitorAlert;
                monitor.Start();

                lock (_stateLock)
                {
                    _monitor = monitor;
                    _logger = logger;
                    _settings = settings;
                    _monitoringActive = true;
                    _monitoringError = null;
                }
            }
            catch (Exception ex)
            {
                if (monitor != null)
                {
                    monitor.AlertRaised -= OnMonitorAlert;
                    try
                    {
                        monitor.Dispose();
                    }
                    catch (Exception disposeEx)
                    {
                        Console.Error.WriteLine($"Ошибка освобождения монитора: {disposeEx.Message}");
                    }
                }

                logger?.Dispose();
                lock (_stateLock)
                {
                    _monitor = null;
                    _logger = null;
                    _monitoringActive = false;
                    _monitoringError = ex.Message;
                }

                throw;
            }
        }

        private void StopMonitoring()
        {
            RdpMonitor? monitor;
            EventLogger? logger;
            lock (_stateLock)
            {
                monitor = _monitor;
                logger = _logger;
                _monitor = null;
                _logger = null;
                _monitoringActive = false;
            }

            if (monitor != null)
            {
                monitor.AlertRaised -= OnMonitorAlert;
                try
                {
                    monitor.Stop();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Ошибка остановки монитора: {ex.Message}");
                }

                monitor.Dispose();
            }

            logger?.Dispose();
        }

        private void OnMonitorAlert(string message)
        {
            _alerts.Add(message);
        }

        private AppSettings LoadSettings(out string? notice)
        {
            AppSettings settings;
            if (!File.Exists(_settingsPath))
            {
                notice = $"Файл {_settingsPath} не найден, используются настройки по умолчанию.";
                settings = new AppSettings();
            }
            else
            {
                notice = null;
                try
                {
                    string json = File.ReadAllText(_settingsPath);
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
                    throw new InvalidOperationException($"Ошибка разбора {_settingsPath}: {ex.Message}", ex);
                }
                catch (IOException ex)
                {
                    throw new InvalidOperationException($"Не удалось прочитать {_settingsPath}: {ex.Message}", ex);
                }
            }

            settings.Normalize();
            List<string> errors = settings.Validate();
            if (errors.Count > 0)
                throw new InvalidOperationException("Ошибки конфигурации:\n  - " + string.Join("\n  - ", errors));

            return settings;
        }

        private void SaveSettingsFile(AppSettings settings)
        {
            string? directory = Path.GetDirectoryName(_settingsPath);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);

            var options = new JsonSerializerOptions
            {
                WriteIndented = true,
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };
            string tempFile = _settingsPath + ".tmp";
            File.WriteAllText(tempFile, JsonSerializer.Serialize(settings, options));
            File.Move(tempFile, _settingsPath, overwrite: true);
        }

        private void TryRestoreSettingsFile(string? oldJson)
        {
            try
            {
                if (oldJson != null)
                {
                    string tempFile = _settingsPath + ".rollback";
                    File.WriteAllText(tempFile, oldJson);
                    File.Move(tempFile, _settingsPath, overwrite: true);
                }
                else if (File.Exists(_settingsPath))
                {
                    File.Delete(_settingsPath);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Не удалось откатить файл настроек: {ex.Message}");
            }
        }

        private static string ResolveLogDirectory(AppSettings settings)
        {
            string configured = settings.Logging.LogDirectory;
            if (string.IsNullOrWhiteSpace(configured))
                return EventLogger.DefaultLogDirectory;

            configured = configured.Trim();
            return Path.IsPathRooted(configured)
                ? configured
                : Path.Combine(AppContext.BaseDirectory, configured);
        }

        private static FirewallHealth FailedHealth(string summary) => new()
        {
            IsEffective = false,
            Summary = summary,
            Problems = new[] { summary }
        };

        private static void PrintStartupInfo(AppSettings settings)
        {
            var cfg = settings.RdpMonitor;

            Console.WriteLine("==============================================================");
            Console.WriteLine("  RDP Monitor – служба мониторинга входов и защиты от перебора");
            Console.WriteLine("==============================================================");
            Console.WriteLine($"Порог: {cfg.FailThreshold} попыток за {cfg.WindowMinutes} мин.");
            Console.WriteLine($"Белый список: {(cfg.WhiteList.Length == 0 ? "(пусто)" : string.Join(", ", cfg.WhiteList))}");
            Console.WriteLine($"Действие при срабатывании: {cfg.ActionType}");
            Console.WriteLine($"Типы неудачных входов: {string.Join(", ", cfg.FailureLogonTypes)}");
            Console.WriteLine($"Типы успешных входов: {string.Join(", ", cfg.SuccessLogonTypes)}");
            Console.WriteLine($"Окно учёта неудач для оповещения об успешном входе: {cfg.SuccessAlertWindowMinutes} мин.");

            if (cfg.ActionType.Equals(nameof(RdpActionType.NetworkDisable), StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrEmpty(cfg.NetworkAdapterName))
                {
                    Console.WriteLine("ВНИМАНИЕ: NetworkAdapterName не указан – будут отключены ВСЕ активные сетевые адаптеры (кроме loopback).");
                }
                else
                {
                    Console.WriteLine($"Отключаемый адаптер: {cfg.NetworkAdapterName}");
                    string? ip = NetworkAdapterHelper.GetAdapterIpAddress(cfg.NetworkAdapterName);
                    Console.WriteLine(ip != null
                        ? $"Локальный IP адаптера: {ip}"
                        : $"Не удалось определить IP для адаптера {cfg.NetworkAdapterName}");
                }

                Console.WriteLine("Сеть будет восстановлена при следующем успешном интерактивном входе (консоль, разблокировка, RDP).");
            }
            else if (cfg.ActionType.Equals(nameof(RdpActionType.FirewallBlock), StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"IP атакующего будет заблокирован в Windows Firewall на {cfg.BlockDurationMinutes} мин. " +
                                  "Правило снимается автоматически по истечении срока, пока служба запущена.");
            }
            else if (cfg.ActionType.Equals(nameof(RdpActionType.AlertOnly), StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Режим AlertOnly: будут только уведомления в журнале и панели управления, без блокировки.");
            }
            else if (cfg.ActionType.Equals(nameof(RdpActionType.Shutdown), StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"Компьютер будет выключен через {cfg.ShutdownDelaySeconds} сек. после срабатывания.");
            }

            Console.WriteLine();
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;

            _cleanupTimer.Change(Timeout.Infinite, Timeout.Infinite);
            _healthTimer.Change(Timeout.Infinite, Timeout.Infinite);
            _cleanupTimer.Dispose();
            _healthTimer.Dispose();

            try
            {
                StopMonitoring();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка остановки мониторинга службы: {ex.Message}");
            }
        }
    }
}
