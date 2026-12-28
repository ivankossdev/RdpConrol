using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Timer = System.Windows.Forms.Timer;

namespace RdpMonitorApp
{
    internal sealed class MainForm : Form
    {
        private const int MaxDisplayedRows = 1_000;

        private readonly RichTextBox _logBox = new();
        private readonly DataGridView _statsGrid = new();
        private readonly DataGridView _userStatsGrid = new();
        private readonly DataGridView _blockedGrid = new();
        private readonly TabPage _statsTab = new("Неудачные попытки");
        private readonly TabPage _userStatsTab = new("Логины (0)");
        private readonly TabPage _blockedTab = new("Заблокированные IP (0)");
        private readonly Label _statusLabel = new();
        private readonly SplitContainer _split = new();
        private readonly Timer _pollTimer = new();
        private readonly ControlPipeClient _client = new();
        private readonly SemaphoreSlim _pipeGate = new(1, 1);

        private NotifyIcon? _notifyIcon;
        private ContextMenuStrip? _trayMenu;
        private MonitorSnapshot? _snapshot;
        private Guid? _serviceSessionId;
        private long _lastLogSequence;
        private long _lastAlertSequence;
        private bool _closing;
        private bool _exitRequested;
        private bool _trayHintShown;
        private bool _pollInProgress;
        private bool _exclusiveOperationInProgress;
        private bool _serviceConnected;
        private bool _connectionFailureLogged;
        private bool _loaded;
        private int _pollTick;

        public MainForm()
        {
            Text = "RDP Monitor — панель управления службой";
            StartPosition = FormStartPosition.CenterScreen;
            MinimumSize = new Size(900, 600);
            Size = new Size(1150, 750);
            Font = new Font("Segoe UI", 9F);
            AutoScaleMode = AutoScaleMode.Font;

            BuildUi();

            _pollTimer.Interval = 500;
            _pollTimer.Tick += PollTimer_Tick;

            Load += MainForm_Load;
            FormClosing += MainForm_FormClosing;
        }

        private void BuildUi()
        {
            var root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 2,
                Padding = new Padding(8)
            };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            _statusLabel.AutoSize = true;
            _statusLabel.Text = "Подключение к службе...";
            _statusLabel.Font = new Font("Segoe UI", 9F, FontStyle.Bold);
            _statusLabel.ForeColor = Color.FromArgb(20, 60, 120);
            _statusLabel.Margin = new Padding(0, 0, 0, 8);
            root.Controls.Add(_statusLabel, 0, 0);

            _split.Dock = DockStyle.Fill;
            _split.Orientation = Orientation.Horizontal;
            _split.SplitterWidth = 6;
            root.Controls.Add(_split, 0, 1);

            var logGroup = new GroupBox
            {
                Text = "Журнал событий",
                Dock = DockStyle.Fill,
                Padding = new Padding(6)
            };
            _logBox.Dock = DockStyle.Fill;
            _logBox.ReadOnly = true;
            _logBox.BackColor = SystemColors.Window;
            _logBox.Font = new Font("Consolas", 9F);
            _logBox.WordWrap = false;
            _logBox.DetectUrls = false;
            _logBox.ScrollBars = RichTextBoxScrollBars.Both;
            logGroup.Controls.Add(_logBox);
            _split.Panel1.Controls.Add(logGroup);

            var statsGroup = new GroupBox
            {
                Text = "Неудачные попытки в текущем окне",
                Dock = DockStyle.Fill,
                Padding = new Padding(6)
            };
            _statsGrid.Dock = DockStyle.Fill;
            _statsGrid.ReadOnly = true;
            _statsGrid.AllowUserToAddRows = false;
            _statsGrid.AllowUserToDeleteRows = false;
            _statsGrid.AllowUserToResizeRows = false;
            _statsGrid.RowHeadersVisible = false;
            _statsGrid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            _statsGrid.MultiSelect = false;
            _statsGrid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            _statsGrid.BackgroundColor = SystemColors.Window;
            _statsGrid.BorderStyle = BorderStyle.None;
            _statsGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "ip",
                HeaderText = "IP-адрес",
                ReadOnly = true,
                FillWeight = 50
            });
            _statsGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "count",
                HeaderText = "Попыток",
                ReadOnly = true,
                FillWeight = 20
            });
            _statsGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "last",
                HeaderText = "Последняя попытка",
                ReadOnly = true,
                FillWeight = 30
            });
            statsGroup.Controls.Add(_statsGrid);

            var tabs = new TabControl { Dock = DockStyle.Fill };
            _statsTab.Padding = new Padding(4);
            _statsTab.Controls.Add(statsGroup);

            _userStatsTab.Padding = new Padding(4);
            var userStatsGroup = new GroupBox
            {
                Text = "Неудачные попытки по логинам",
                Dock = DockStyle.Fill,
                Padding = new Padding(6)
            };
            _userStatsGrid.Dock = DockStyle.Fill;
            _userStatsGrid.ReadOnly = true;
            _userStatsGrid.AllowUserToAddRows = false;
            _userStatsGrid.AllowUserToDeleteRows = false;
            _userStatsGrid.AllowUserToResizeRows = false;
            _userStatsGrid.RowHeadersVisible = false;
            _userStatsGrid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            _userStatsGrid.MultiSelect = false;
            _userStatsGrid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            _userStatsGrid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
            _userStatsGrid.BackgroundColor = SystemColors.Window;
            _userStatsGrid.BorderStyle = BorderStyle.None;
            _userStatsGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "user",
                HeaderText = "Пользователь",
                ReadOnly = true,
                FillWeight = 30f
            });
            _userStatsGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "ip",
                HeaderText = "IP-адрес",
                ReadOnly = true,
                FillWeight = 22f
            });
            _userStatsGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "count",
                HeaderText = "Попыток",
                ReadOnly = true,
                FillWeight = 10f
            });
            _userStatsGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "last",
                HeaderText = "Последняя попытка",
                ReadOnly = true,
                FillWeight = 16f
            });
            var reasonColumn = new DataGridViewTextBoxColumn
            {
                Name = "reason",
                HeaderText = "Причина",
                ReadOnly = true,
                FillWeight = 38f
            };
            reasonColumn.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            _userStatsGrid.Columns.Add(reasonColumn);
            userStatsGroup.Controls.Add(_userStatsGrid);
            _userStatsTab.Controls.Add(userStatsGroup);

            _blockedTab.Padding = new Padding(4);
            var blockedGroup = new GroupBox
            {
                Text = "Временные блокировки Windows Firewall (двойной клик по строке — разблокировать)",
                Dock = DockStyle.Fill,
                Padding = new Padding(6)
            };
            _blockedGrid.Dock = DockStyle.Fill;
            _blockedGrid.AllowUserToAddRows = false;
            _blockedGrid.AllowUserToDeleteRows = false;
            _blockedGrid.AllowUserToResizeRows = false;
            _blockedGrid.RowHeadersVisible = false;
            _blockedGrid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            _blockedGrid.MultiSelect = false;
            _blockedGrid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            _blockedGrid.BackgroundColor = SystemColors.Window;
            _blockedGrid.BorderStyle = BorderStyle.None;
            _blockedGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "ip",
                HeaderText = "IP-адрес",
                ReadOnly = true,
                FillWeight = 45f
            });
            _blockedGrid.Columns.Add(new DataGridViewTextBoxColumn
            {
                Name = "until",
                HeaderText = "Действует до (локальное время)",
                ReadOnly = true,
                FillWeight = 55f
            });
            _blockedGrid.CellDoubleClick += BlockedGrid_CellDoubleClick;
            blockedGroup.Controls.Add(_blockedGrid);
            _blockedTab.Controls.Add(blockedGroup);

            tabs.TabPages.Add(_statsTab);
            tabs.TabPages.Add(_userStatsTab);
            tabs.TabPages.Add(_blockedTab);
            _split.Panel2.Controls.Add(tabs);

            Controls.Add(root);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            try
            {
                int distance = Math.Max(150, (int)(_split.Height * 0.62));
                if (distance < _split.Height - 100)
                    _split.SplitterDistance = distance;
            }
            catch (Exception)
            {
                // Не критично: останется положение разделителя по умолчанию.
            }
        }

        private async void MainForm_Load(object? sender, EventArgs e)
        {
            if (_loaded)
                return;

            _loaded = true;
            InitializeTrayIcon();
            _statusLabel.Text = $"Подключение к службе {ControlProtocol.ServiceName}...";

            await PollServiceAsync(includeDetails: true);

            if (!_closing && !IsDisposed)
                _pollTimer.Start();
        }

        private void MainForm_FormClosing(object? sender, FormClosingEventArgs e)
        {
            if (!_exitRequested && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                HideToTray();
                return;
            }

            if (_closing)
                return;

            _closing = true;
            _pollTimer.Stop();

            if (_notifyIcon != null)
            {
                _notifyIcon.Visible = false;
                _notifyIcon.Dispose();
                _notifyIcon = null;
            }

            _trayMenu?.Dispose();
            _trayMenu = null;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _pollTimer.Dispose();
            }

            base.Dispose(disposing);
        }

        private async void PollTimer_Tick(object? sender, EventArgs e)
        {
            if (_closing || _pollInProgress || _exclusiveOperationInProgress)
                return;

            _pollTick++;
            bool includeDetails = _pollTick % 4 == 0;
            await PollServiceAsync(includeDetails);
        }

        private async Task PollServiceAsync(bool includeDetails)
        {
            if (_pollInProgress || _closing)
                return;

            _pollInProgress = true;
            try
            {
                if (!await _pipeGate.WaitAsync(0))
                    return;

                try
                {
                    var request = new ControlRequest
                    {
                        Action = ControlProtocol.ActionGetSnapshot,
                        IncludeDetails = includeDetails,
                        SinceLogSequence = _lastLogSequence,
                        SinceAlertSequence = _lastAlertSequence
                    };

                    ControlResponse response;
                    try
                    {
                        response = await _client.SendAsync(
                            request,
                            TimeSpan.FromMilliseconds(800),
                            TimeSpan.FromSeconds(8));
                    }
                    catch (Exception ex)
                    {
                        HandleConnectionUnavailable(ex);
                        return;
                    }

                    if (_closing || IsDisposed)
                        return;

                    if (!response.Success || response.Snapshot == null)
                    {
                        HandleConnectionUnavailable(new InvalidOperationException(
                            response.Error ?? "Служба вернула пустой ответ."));
                        return;
                    }

                    MonitorSnapshot snapshot = response.Snapshot;
                    bool newSession = false;

                    if (_serviceSessionId.HasValue && _serviceSessionId.Value != snapshot.SessionId)
                    {
                        request.SinceLogSequence = 0;
                        request.SinceAlertSequence = 0;
                        try
                        {
                            response = await _client.SendAsync(
                                request,
                                TimeSpan.FromMilliseconds(800),
                                TimeSpan.FromSeconds(8));
                        }
                        catch (Exception ex)
                        {
                            HandleConnectionUnavailable(ex);
                            return;
                        }

                        if (_closing || IsDisposed)
                            return;

                        if (!response.Success || response.Snapshot == null)
                        {
                            HandleConnectionUnavailable(new InvalidOperationException(
                                response.Error ?? "Служба вернула пустой ответ."));
                            return;
                        }

                        snapshot = response.Snapshot;
                        newSession = true;
                    }
                    else if (!_serviceSessionId.HasValue)
                    {
                        newSession = true;
                    }

                    bool wasDisconnectedLogged = _connectionFailureLogged;
                    _serviceConnected = true;
                    _connectionFailureLogged = false;

                    if (wasDisconnectedLogged)
                        AppendLogLine("Связь со службой восстановлена.");

                    ApplySnapshot(snapshot, includeDetails, newSession);
                }
                finally
                {
                    _pipeGate.Release();
                }
            }
            catch (Exception ex)
            {
                if (!_closing && !IsDisposed)
                    HandleConnectionUnavailable(ex);
            }
            finally
            {
                _pollInProgress = false;
            }
        }

        private void ApplySnapshot(MonitorSnapshot snapshot, bool includeDetails, bool newSession)
        {
            if (_closing || IsDisposed)
                return;

            if (newSession)
            {
                _logBox.Clear();
                _lastLogSequence = 0;
                _lastAlertSequence = 0;
                ClearServiceData();
            }

            _serviceSessionId = snapshot.SessionId;
            _snapshot = snapshot;

            AppendLogEntries(snapshot.LogEntries);
            _lastLogSequence = snapshot.LastLogSequence;

            if (newSession)
            {
                // Старые уведомления не показываем всплывающими подсказками,
                // но sequence фиксируем, чтобы не показать их при следующем опросе.
                _lastAlertSequence = snapshot.LastAlertSequence;
            }
            else
            {
                foreach (AlertLine alert in snapshot.Alerts)
                    _notifyIcon?.ShowBalloonTip(5000, "RDP Monitor", alert.Message, ToolTipIcon.Warning);
                _lastAlertSequence = snapshot.LastAlertSequence;
            }

            if (includeDetails)
            {
                UpdateStatistics(snapshot);
                UpdateBlockedIps(snapshot);
            }

            _statusLabel.Text = BuildStatus(snapshot);
        }

        private void HandleConnectionUnavailable(Exception exception)
        {
            if (_closing || IsDisposed)
                return;

            if (!_connectionFailureLogged)
            {
                _connectionFailureLogged = true;
                AppendLogLine($"Служба {ControlProtocol.ServiceName} недоступна: {exception.Message}");
                AppendLogLine("Убедитесь, что служба установлена и запущена (см. README и install-service.ps1).");
            }

            if (_serviceConnected || _snapshot != null)
            {
                _serviceConnected = false;
                _snapshot = null;
                ClearServiceData();
            }

            string serviceState = GetServiceStateText();
            _statusLabel.Text = $"Служба {ControlProtocol.ServiceName}: {serviceState}  |  {exception.Message}";
        }

        private static string GetServiceStateText()
        {
            try
            {
                using var controller = new ServiceController(ControlProtocol.ServiceName);
                return controller.Status switch
                {
                    ServiceControllerStatus.Running => "запущена, но канал управления недоступен",
                    ServiceControllerStatus.Stopped => "остановлена",
                    ServiceControllerStatus.StartPending => "запускается",
                    ServiceControllerStatus.StopPending => "останавливается",
                    ServiceControllerStatus.Paused => "приостановлена",
                    ServiceControllerStatus.PausePending => "приостанавливается",
                    ServiceControllerStatus.ContinuePending => "возобновляется",
                    _ => $"состояние: {controller.Status}"
                };
            }
            catch (InvalidOperationException)
            {
                return "не установлена";
            }
            catch (Exception ex)
            {
                return $"состояние неизвестно ({ex.Message})";
            }
        }

        private void ClearServiceData()
        {
            if (_statsGrid.IsDisposed || _userStatsGrid.IsDisposed || _blockedGrid.IsDisposed)
                return;

            _statsGrid.Rows.Clear();
            _userStatsGrid.Rows.Clear();
            _blockedGrid.Rows.Clear();
            _statsTab.Text = "Неудачные попытки";
            _userStatsTab.Text = "Логины (0)";
            _blockedTab.Text = "Заблокированные IP (0)";
        }

        private void UpdateStatistics(MonitorSnapshot snapshot)
        {
            if (_statsGrid.IsDisposed || _userStatsGrid.IsDisposed)
                return;

            _statsGrid.SuspendLayout();
            try
            {
                _statsGrid.Rows.Clear();
                foreach (IpFailureStatDto stat in snapshot.IpStatistics)
                {
                    string ip = stat.Ip + (stat.WhiteListed ? " (белый)" : "");
                    _statsGrid.Rows.Add(ip, stat.Count, stat.LastAttempt.ToString("HH:mm:ss"));
                }
            }
            finally
            {
                _statsGrid.ResumeLayout();
            }

            _statsTab.Text = FormatTabTitle("Неудачные попытки", snapshot.IpStatistics.Length, snapshot.IpTotalCount);

            _userStatsGrid.SuspendLayout();
            try
            {
                _userStatsGrid.Rows.Clear();
                foreach (UserFailureStatDto stat in snapshot.UserStatistics)
                {
                    _userStatsGrid.Rows.Add(
                        stat.User,
                        stat.Ip,
                        stat.Count,
                        stat.LastAttempt.ToString("HH:mm:ss"),
                        stat.Reason);
                }
            }
            finally
            {
                _userStatsGrid.ResumeLayout();
            }

            _userStatsTab.Text = FormatTabTitle("Логины", snapshot.UserStatistics.Length, snapshot.UserTotalCount);
        }

        private void UpdateBlockedIps(MonitorSnapshot snapshot)
        {
            if (_blockedGrid.IsDisposed)
                return;

            _blockedGrid.SuspendLayout();
            try
            {
                _blockedGrid.Rows.Clear();
                foreach (BlockedIpDto block in snapshot.BlockedIps)
                {
                    _blockedGrid.Rows.Add(
                        block.Ip,
                        block.BlockedUntilUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss"));
                }
            }
            finally
            {
                _blockedGrid.ResumeLayout();
            }

            _blockedTab.Text = FormatTabTitle("Заблокированные IP", snapshot.BlockedIps.Length, snapshot.BlockedTotalCount);
        }

        private static string FormatTabTitle(string title, int shown, int total)
        {
            if (total == 0)
                return title;
            return shown < total ? $"{title} ({shown} из {total})" : $"{title} ({total})";
        }

        private static string BuildStatus(MonitorSnapshot snapshot)
        {
            var cfg = snapshot.Settings.RdpMonitor;
            string details;

            if (AppSettings.TryParseActionType(cfg.ActionType, out RdpActionType actionType))
            {
                details = actionType switch
                {
                    RdpActionType.FirewallBlock =>
                        $"блокировка IP в Windows Firewall на {cfg.BlockDurationMinutes} мин. " +
                        $"(сейчас заблокировано: {snapshot.BlockedTotalCount})",
                    RdpActionType.AlertOnly => "только уведомления, без блокировки",
                    RdpActionType.NetworkDisable => string.IsNullOrWhiteSpace(cfg.NetworkAdapterName)
                        ? $"отключение всех активных адаптеров{(snapshot.IsNetworkDisabled ? " (сеть отключена)" : "")}"
                        : $"отключение адаптера {cfg.NetworkAdapterName}{(snapshot.IsNetworkDisabled ? " (сеть отключена)" : "")}",
                    RdpActionType.Shutdown => $"выключение через {cfg.ShutdownDelaySeconds} сек.",
                    _ => cfg.ActionType
                };
            }
            else
            {
                details = cfg.ActionType;
            }

            string monitoring = snapshot.MonitoringActive
                ? "Мониторинг запущен"
                : "Мониторинг ОСТАНОВЛЕН";

            string status = $"Служба {ControlProtocol.ServiceName}: работает  |  {monitoring}  |  " +
                            $"Действие: {cfg.ActionType} — {details}";

            if (!string.IsNullOrEmpty(snapshot.MonitoringError))
                status += $"  |  Ошибка: {snapshot.MonitoringError}";

            if (!snapshot.FirewallHealth.IsEffective)
                status += "  |  ⚠️ Windows Firewall не применяет правила — подробности в журнале";

            return status;
        }

        private void AppendLogLine(string message)
        {
            AppendLogText(message + Environment.NewLine);
        }

        private void AppendLogEntries(System.Collections.Generic.IEnumerable<LogLine> entries)
        {
            var builder = new StringBuilder();
            foreach (LogLine entry in entries)
                builder.Append(entry.Message).Append(Environment.NewLine);

            if (builder.Length > 0)
                AppendLogText(builder.ToString());
        }

        private void AppendLogText(string text)
        {
            if (_closing || IsDisposed || _logBox.IsDisposed)
                return;

            _logBox.AppendText(text);
            if (_logBox.TextLength > 400_000)
            {
                int removeCount = _logBox.TextLength - 200_000;
                _logBox.Select(0, removeCount);
                _logBox.SelectedText = string.Empty;
            }

            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
        }

        private async Task<ControlResponse?> TrySendCommandAsync(ControlRequest request, TimeSpan responseTimeout)
        {
            if (_exclusiveOperationInProgress || _closing)
                return null;

            _exclusiveOperationInProgress = true;
            try
            {
                await _pipeGate.WaitAsync();
                try
                {
                    return await _client.SendAsync(
                        request,
                        TimeSpan.FromSeconds(2),
                        responseTimeout);
                }
                finally
                {
                    _pipeGate.Release();
                }
            }
            catch (Exception ex)
            {
                if (!_closing && !IsDisposed)
                    HandleConnectionUnavailable(ex);
                return null;
            }
            finally
            {
                _exclusiveOperationInProgress = false;
            }
        }

        private async Task RefreshHealthAsync()
        {
            if (_snapshot == null || _exclusiveOperationInProgress || _closing)
                return;

            var request = new ControlRequest
            {
                Action = ControlProtocol.ActionRefreshHealth,
                IncludeDetails = false,
                SinceLogSequence = _lastLogSequence,
                SinceAlertSequence = _lastAlertSequence
            };

            ControlResponse? response = await TrySendCommandAsync(request, TimeSpan.FromSeconds(20));
            if (_closing || IsDisposed)
                return;

            if (response == null)
                return;

            if (!response.Success)
            {
                AppendLogLine($"Не удалось обновить состояние Windows Firewall: {response.Error}");
                return;
            }

            await PollServiceAsync(includeDetails: false);
        }

        private async Task ShowSettingsDialogAsync()
        {
            if (_snapshot == null)
            {
                MessageBox.Show(this,
                    $"Служба {ControlProtocol.ServiceName} недоступна. Проверьте, что она установлена и запущена.",
                    "RDP Monitor", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (_exclusiveOperationInProgress)
                return;

            using var form = new SettingsForm(_snapshot.Settings);
            if (form.ShowDialog(this) != DialogResult.OK)
                return;

            var request = new ControlRequest
            {
                Action = ControlProtocol.ActionUpdateSettings,
                Settings = form.Settings,
                IncludeDetails = true,
                SinceLogSequence = _lastLogSequence,
                SinceAlertSequence = _lastAlertSequence
            };

            ControlResponse? response = await TrySendCommandAsync(request, TimeSpan.FromSeconds(120));
            if (_closing || IsDisposed)
                return;

            if (response == null)
                return;

            if (!response.Success)
            {
                MessageBox.Show(this,
                    $"Не удалось применить настройки: {response.Error}",
                    "RDP Monitor", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            await PollServiceAsync(includeDetails: true);
        }

        private void InitializeTrayIcon()
        {
            _trayMenu = new ContextMenuStrip();

            var openLogsItem = new ToolStripMenuItem("Открыть папку с логами");
            openLogsItem.Click += (_, _) => OpenLogFolderFromTray();

            var showAdaptersItem = new ToolStripMenuItem("Показать адаптеры");
            showAdaptersItem.Click += (_, _) => ShowAdaptersFromTray();

            var settingsItem = new ToolStripMenuItem("Настройки");
            settingsItem.Click += (_, _) => ShowSettingsFromTray();

            var exitItem = new ToolStripMenuItem("Выйти из программы");
            exitItem.Click += (_, _) => ExitApplication();

            _trayMenu.Items.Add(openLogsItem);
            _trayMenu.Items.Add(showAdaptersItem);
            _trayMenu.Items.Add(settingsItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(exitItem);

            _notifyIcon = new NotifyIcon
            {
                Icon = SystemIcons.Application,
                Text = "RDP Monitor",
                Visible = true,
                ContextMenuStrip = _trayMenu
            };
            _notifyIcon.DoubleClick += (_, _) => ShowLogFromTray();
        }

        private void RestoreFromTray()
        {
            if (WindowState == FormWindowState.Minimized)
                WindowState = FormWindowState.Normal;
            Show();
            Activate();
            BringToFront();
        }

        private void HideToTray()
        {
            Hide();
            if (!_trayHintShown)
            {
                _trayHintShown = true;
                _notifyIcon?.ShowBalloonTip(
                    3000,
                    "RDP Monitor",
                    "Панель управления скрыта в трей. Служба продолжает работать. Выход — через меню значка.",
                    ToolTipIcon.Info);
            }
        }

        private void ExitApplication()
        {
            _exitRequested = true;
            Close();
        }

        private void ShowLogFromTray()
        {
            RestoreFromTray();
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
            _logBox.Focus();
            _ = RefreshHealthAsync();
        }

        private void OpenLogFolderFromTray()
        {
            string? logDir = _snapshot?.LogDirectory;
            if (string.IsNullOrWhiteSpace(logDir))
                logDir = EventLogger.DefaultLogDirectory;

            try
            {
                Directory.CreateDirectory(logDir);
                Process.Start(new ProcessStartInfo
                {
                    FileName = logDir,
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    $"Не удалось открыть папку с логами: {ex.Message}\n{logDir}",
                    "RDP Monitor",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
        }

        private void ShowAdaptersFromTray()
        {
            RestoreFromTray();
            ShowAdaptersDialog();
        }

        private async void ShowSettingsFromTray()
        {
            RestoreFromTray();
            await ShowSettingsDialogAsync();
        }

        private void ShowAdaptersDialog()
        {
            using var form = new AdaptersForm(_snapshot?.Settings.RdpMonitor.NetworkAdapterName);
            form.ShowDialog(this);
        }

        private async void BlockedGrid_CellDoubleClick(object? sender, DataGridViewCellEventArgs e)
        {
            if (e.RowIndex < 0 || e.ColumnIndex < 0 || _snapshot == null)
                return;

            string? ip = _blockedGrid.Rows[e.RowIndex].Cells["ip"].Value?.ToString();
            if (string.IsNullOrEmpty(ip))
                return;

            var answer = MessageBox.Show(
                this,
                $"Разблокировать IP {ip} в Windows Firewall?",
                "Разблокировка",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (answer != DialogResult.Yes)
                return;

            var request = new ControlRequest
            {
                Action = ControlProtocol.ActionUnblockIp,
                Ip = ip,
                IncludeDetails = true,
                SinceLogSequence = _lastLogSequence,
                SinceAlertSequence = _lastAlertSequence
            };

            ControlResponse? response = await TrySendCommandAsync(request, TimeSpan.FromSeconds(30));
            if (_closing || IsDisposed)
                return;

            if (response == null)
                return;

            if (!response.Success)
            {
                MessageBox.Show(this, $"Не удалось разблокировать {ip}: {response.Error}", "RDP Monitor",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            await PollServiceAsync(includeDetails: true);
        }
    }
}
