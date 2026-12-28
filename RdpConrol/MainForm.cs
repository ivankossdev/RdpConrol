using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text.Encodings.Web;
using System.Text.Json;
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
        private readonly Timer _logTimer = new();
        private readonly Timer _statsTimer = new();
        private readonly Timer _blockTimer = new();

        private UiTextWriter? _writer;
        private EventLogger? _logger;
        private RdpMonitor? _monitor;
        private FirewallBlocker? _firewallBlocker;
        private AppSettings? _settings;
        private NotifyIcon? _notifyIcon;
        private ContextMenuStrip? _trayMenu;
        private bool _closing;
        private bool _exitRequested;
        private bool _trayHintShown;
        private bool _blockCleanupInProgress;
        private string? _firewallWarning;

        public MainForm()
        {
            Text = "RDP Monitor";
            StartPosition = FormStartPosition.CenterScreen;
            MinimumSize = new Size(900, 600);
            Size = new Size(1150, 750);
            Font = new Font("Segoe UI", 9F);
            AutoScaleMode = AutoScaleMode.Font;

            BuildUi();

            _logTimer.Interval = 150;
            _logTimer.Tick += (_, _) => FlushLog();
            _statsTimer.Interval = 2000;
            _statsTimer.Tick += (_, _) => UpdateStatistics();
            _blockTimer.Interval = 15_000;
            _blockTimer.Tick += async (_, _) =>
            {
                if (_blockCleanupInProgress || _firewallBlocker == null)
                    return;

                _blockCleanupInProgress = true;
                FirewallBlocker blocker = _firewallBlocker;
                try
                {
                    // Снятие правил вызывает PowerShell; не блокируем UI-поток.
                    await Task.Run(blocker.RemoveExpiredBlocks);
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Ошибка снятия истёкших блокировок: {ex.Message}");
                }
                finally
                {
                    _blockCleanupInProgress = false;
                }
            };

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
            _statusLabel.Text = "Инициализация...";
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

        private void MainForm_Load(object? sender, EventArgs e)
        {
            if (_writer != null)
                return;

            _writer = new UiTextWriter();
            Console.SetOut(_writer);
            Console.SetError(_writer);
            _logTimer.Start();

            try
            {
                InitializeTrayIcon();

                var settings = LoadSettings(out string? notice);
                if (!string.IsNullOrEmpty(notice))
                    Console.WriteLine(notice);

                PrintStartupInfo(settings);

                _firewallBlocker = new FirewallBlocker();
                _firewallBlocker.BlocksChanged += FirewallBlocker_BlocksChanged;
                if (!_firewallBlocker.CleanupOnStartup(out string cleanupError))
                    Console.WriteLine($"Предупреждение: не удалось очистить/восстановить правила Windows Firewall: {cleanupError}");
                UpdateBlockedIps();

                StartMonitoring(settings);
                RefreshFirewallHealth(showBalloon: true, logHealthy: true);
                _statsTimer.Start();
                _blockTimer.Start();
                UpdateStatistics();
                FlushLog();
            }
            catch (Exception ex)
            {
                string message = $"Ошибка запуска: {ex.Message}";
                _writer.WriteLine(message);
                FlushLog();
                _statusLabel.Text = "Мониторинг не запущен";
                MessageBox.Show(this, message, "RDP Monitor", MessageBoxButtons.OK, MessageBoxIcon.Error);
                _exitRequested = true;
                BeginInvoke(new Action(Close));
            }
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
            _logTimer.Stop();
            _statsTimer.Stop();
            _blockTimer.Stop();
            FlushLog();

            if (_firewallBlocker != null)
                _firewallBlocker.BlocksChanged -= FirewallBlocker_BlocksChanged;

            StopMonitoring();

            if (_notifyIcon != null)
            {
                _notifyIcon.Visible = false;
                _notifyIcon.Dispose();
                _notifyIcon = null;
            }

            _trayMenu?.Dispose();
            _trayMenu = null;
        }

        private void StartMonitoring(AppSettings settings)
        {
            if (settings.Logging.Enabled)
            {
                string logDir = ResolveLogDirectory(settings);
                _logger = new EventLogger(logDir, settings.Logging.FilePrefix);
                Console.WriteLine($"Логирование включено: {Path.Combine(logDir, $"{settings.Logging.FilePrefix}_YYYY-MM-DD.log")}");
            }

            var monitor = new RdpMonitor(settings, _logger, _firewallBlocker);
            monitor.AlertRaised += OnMonitorAlert;
            try
            {
                monitor.Start();
            }
            catch
            {
                monitor.AlertRaised -= OnMonitorAlert;
                monitor.Dispose();
                _logger?.Dispose();
                _logger = null;
                throw;
            }

            _monitor = monitor;
            _settings = settings;
        }

        private void StopMonitoring()
        {
            if (_monitor != null)
            {
                _monitor.AlertRaised -= OnMonitorAlert;
                try
                {
                    _monitor.Stop();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Ошибка остановки монитора: {ex.Message}");
                }

                _monitor.Dispose();
                _monitor = null;
            }

            _logger?.Dispose();
            _logger = null;
        }

        private void ApplyNewSettings(AppSettings newSettings)
        {
            var oldSettings = _settings;
            string configPath = SettingsFilePath;
            string? oldJson;
            try
            {
                oldJson = File.Exists(configPath) ? File.ReadAllText(configPath) : null;
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, $"Не удалось прочитать файл настроек: {ex.Message}", "RDP Monitor",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            try
            {
                SaveSettingsFile(configPath, newSettings);
                StopMonitoring();
                StartMonitoring(newSettings);
                RefreshFirewallHealth(showBalloon: true, logHealthy: true);
                Console.WriteLine("✅ Настройки сохранены и применены.");
                UpdateStatistics();
            }
            catch (Exception ex)
            {
                try
                {
                    if (oldJson != null)
                        File.WriteAllText(configPath, oldJson);
                    else if (File.Exists(configPath))
                        File.Delete(configPath);
                }
                catch (Exception)
                {
                    // Не удалось откатить файл настроек — покажем основную ошибку ниже.
                }

                if (oldSettings != null)
                {
                    try
                    {
                        StopMonitoring();
                        StartMonitoring(oldSettings);
                    }
                    catch (Exception)
                    {
                        // Старые настройки тоже не применились — сообщим об этом пользователю.
                    }
                }

                MessageBox.Show(this, $"Не удалось применить настройки: {ex.Message}", "RDP Monitor",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static string ResolveLogDirectory(AppSettings settings)
            => string.IsNullOrWhiteSpace(settings.Logging.LogDirectory)
                ? EventLogger.DefaultLogDirectory
                : settings.Logging.LogDirectory;

        private static string SettingsFilePath
            => Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "appsettings.json");

        private static void SaveSettingsFile(string path, AppSettings settings)
        {
            var options = new JsonSerializerOptions
            {
                WriteIndented = true,
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };
            File.WriteAllText(path, JsonSerializer.Serialize(settings, options));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _logTimer.Dispose();
                _statsTimer.Dispose();
                _blockTimer.Dispose();
            }

            base.Dispose(disposing);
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
                    "Программа продолжает работать в трее. Выход — через меню значка.",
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
            RefreshFirewallHealth(showBalloon: false, logHealthy: false);
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
            _logBox.Focus();
        }

        private void OpenLogFolderFromTray()
        {
            string logDir = _settings != null
                ? ResolveLogDirectory(_settings)
                : EventLogger.DefaultLogDirectory;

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

        private void ShowSettingsFromTray()
        {
            RestoreFromTray();
            ShowSettingsDialog();
        }

        private void ShowAdaptersDialog()
        {
            using var form = new AdaptersForm(_settings?.RdpMonitor.NetworkAdapterName);
            form.ShowDialog(this);
        }

        private void ShowSettingsDialog()
        {
            if (_settings == null)
                return;

            using var form = new SettingsForm(_settings);
            if (form.ShowDialog(this) == DialogResult.OK)
                ApplyNewSettings(form.Settings);
        }

        private void OnMonitorAlert(string message)
        {
            if (IsDisposed)
                return;

            if (InvokeRequired)
            {
                try
                {
                    BeginInvoke(new Action<string>(OnMonitorAlert), message);
                }
                catch (InvalidOperationException)
                {
                    // Окно уже закрывается.
                }

                return;
            }

            _notifyIcon?.ShowBalloonTip(5000, "RDP Monitor", message, ToolTipIcon.Warning);
        }

        private void FirewallBlocker_BlocksChanged()
        {
            if (IsDisposed)
                return;

            if (InvokeRequired)
            {
                try
                {
                    BeginInvoke(new Action(UpdateBlockedIps));
                }
                catch (InvalidOperationException)
                {
                    // Окно уже закрывается.
                }

                return;
            }

            UpdateBlockedIps();
        }

        private void UpdateBlockedIps()
        {
            if (_firewallBlocker == null || _blockedGrid.IsDisposed)
                return;

            var blocks = _firewallBlocker.GetBlocks();
            int totalBlocks = blocks.Count;
            int shownBlocks = Math.Min(totalBlocks, MaxDisplayedRows);
            _blockedGrid.SuspendLayout();
            try
            {
                _blockedGrid.Rows.Clear();
                foreach (var block in blocks.Take(MaxDisplayedRows))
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

            _blockedTab.Text = FormatTabTitle("Заблокированные IP", shownBlocks, totalBlocks);
        }

        private void BlockedGrid_CellDoubleClick(object? sender, DataGridViewCellEventArgs e)
        {
            if (e.RowIndex < 0 || e.ColumnIndex < 0 || _firewallBlocker == null)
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

            if (!_firewallBlocker.UnblockIp(ip, out string error))
            {
                MessageBox.Show(this, $"Не удалось разблокировать {ip}: {error}", "RDP Monitor",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void FlushLog()
        {
            if (_writer == null || _logBox.IsDisposed)
                return;

            string text = _writer.Drain();
            if (text.Length == 0)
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

        private void UpdateStatistics()
        {
            if (_monitor == null)
                return;

            var stats = _monitor.GetStatistics();
            int totalIps = stats.Count;
            int shownIps = Math.Min(totalIps, MaxDisplayedRows);
            _statsGrid.SuspendLayout();
            try
            {
                _statsGrid.Rows.Clear();
                foreach (var kvp in stats
                             .OrderByDescending(k => k.Value.Count)
                             .ThenBy(k => k.Key)
                             .Take(MaxDisplayedRows))
                {
                    string ip = kvp.Key + (_monitor.IsWhiteListed(kvp.Key) ? " (белый)" : "");
                    _statsGrid.Rows.Add(ip, kvp.Value.Count, kvp.Value.LastAttempt.ToString("HH:mm:ss"));
                }
            }
            finally
            {
                _statsGrid.ResumeLayout();
            }

            _statsTab.Text = FormatTabTitle("Неудачные попытки", shownIps, totalIps);

            var userStats = _monitor.GetUserStatistics();
            int totalUsers = userStats.Count;
            int shownUsers = Math.Min(totalUsers, MaxDisplayedRows);
            _userStatsGrid.SuspendLayout();
            try
            {
                _userStatsGrid.Rows.Clear();
                foreach (var stat in userStats.Take(MaxDisplayedRows))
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

            _userStatsTab.Text = FormatTabTitle("Логины", shownUsers, totalUsers);

            if (_settings != null)
                _statusLabel.Text = BuildStatus(_settings);
        }

        private static string FormatTabTitle(string title, int shown, int total)
        {
            if (total == 0)
                return title;
            return shown < total ? $"{title} ({shown} из {total})" : $"{title} ({total})";
        }

        private string BuildStatus(AppSettings settings)
        {
            var cfg = settings.RdpMonitor;
            string details;

            if (AppSettings.TryParseActionType(cfg.ActionType, out RdpActionType actionType))
            {
                details = actionType switch
                {
                    RdpActionType.FirewallBlock =>
                        $"блокировка IP в Windows Firewall на {cfg.BlockDurationMinutes} мин. " +
                        $"(сейчас заблокировано: {_firewallBlocker?.GetBlocks().Count ?? 0})",
                    RdpActionType.AlertOnly => "только уведомления, без блокировки",
                    RdpActionType.NetworkDisable => string.IsNullOrWhiteSpace(cfg.NetworkAdapterName)
                        ? $"отключение всех активных адаптеров{(_monitor?.IsNetworkDisabled == true ? " (сеть отключена)" : "")}"
                        : $"отключение адаптера {cfg.NetworkAdapterName}{(_monitor?.IsNetworkDisabled == true ? " (сеть отключена)" : "")}",
                    RdpActionType.Shutdown => $"выключение через {cfg.ShutdownDelaySeconds} сек.",
                    _ => cfg.ActionType
                };
            }
            else
            {
                details = cfg.ActionType;
            }

            string status = $"Мониторинг запущен  |  Действие: {cfg.ActionType} — {details}";
            if (!string.IsNullOrEmpty(_firewallWarning))
                status += $"  |  ⚠️ {_firewallWarning}";
            return status;
        }

        private void RefreshFirewallHealth(bool showBalloon, bool logHealthy)
        {
            if (_firewallBlocker == null || _settings == null)
                return;

            if (!AppSettings.TryParseActionType(_settings.RdpMonitor.ActionType, out RdpActionType action) ||
                action != RdpActionType.FirewallBlock)
            {
                _firewallWarning = null;
                return;
            }

            var health = _firewallBlocker.GetFirewallHealth();
            if (health.IsEffective)
            {
                bool hadWarning = _firewallWarning != null;
                _firewallWarning = null;
                if (logHealthy || hadWarning)
                {
                    string message = $"Windows Firewall активен и применяет локальные правила ({health.Summary}).";
                    Console.WriteLine(message);
                    _logger?.Log(message);
                }

                return;
            }

            bool wasWarning = _firewallWarning != null;
            _firewallWarning = "Windows Firewall не применяет правила — подробности в журнале";
            if (!wasWarning || showBalloon)
            {
                string message = $"⚠️ Windows Firewall не применяет локальные правила: {health.Summary}";
                Console.WriteLine(message);
                _logger?.Log(message);
                if (showBalloon)
                    OnMonitorAlert(message);
            }
        }

        private static void PrintStartupInfo(AppSettings settings)
        {
            var cfg = settings.RdpMonitor;

            Console.WriteLine("==============================================================");
            Console.WriteLine("  RDP Monitor – логирование входов и защита от перебора");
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
                    if (ip != null)
                        Console.WriteLine($"Локальный IP адаптера: {ip}");
                    else
                        Console.WriteLine($"Не удалось определить IP для адаптера {cfg.NetworkAdapterName}");
                }

                Console.WriteLine("Сеть будет восстановлена при следующем успешном интерактивном входе (консоль, разблокировка, RDP).");
            }
            else if (cfg.ActionType.Equals(nameof(RdpActionType.FirewallBlock), StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"IP атакующего будет заблокирован в Windows Firewall на {cfg.BlockDurationMinutes} мин. " +
                                  "Правило снимается автоматически по истечении срока, пока программа запущена.");
            }
            else if (cfg.ActionType.Equals(nameof(RdpActionType.AlertOnly), StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Режим AlertOnly: будут только уведомления в окне и в трее, без блокировки.");
            }
            else if (cfg.ActionType.Equals(nameof(RdpActionType.Shutdown), StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"Компьютер будет выключен через {cfg.ShutdownDelaySeconds} сек. после срабатывания.");
            }

            Console.WriteLine();
        }

        private static AppSettings LoadSettings(out string? notice)
        {
            string jsonPath = SettingsFilePath;
            AppSettings settings;

            if (!File.Exists(jsonPath))
            {
                notice = $"Файл {jsonPath} не найден, используются настройки по умолчанию.";
                settings = new AppSettings();
            }
            else
            {
                notice = null;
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
