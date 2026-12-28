using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace RdpMonitorApp
{
    internal sealed class SettingsForm : Form
    {
        private readonly ComboBox _actionType = new();
        private readonly NumericUpDown _failThreshold = new();
        private readonly NumericUpDown _windowMinutes = new();
        private readonly NumericUpDown _successAlertWindow = new();
        private readonly NumericUpDown _blockDuration = new();
        private readonly NumericUpDown _shutdownDelay = new();
        private readonly TextBox _networkAdapterName = new();
        private readonly TextBox _whiteList = new();
        private readonly TextBox _failureLogonTypes = new();
        private readonly TextBox _successLogonTypes = new();
        private readonly CheckBox _loggingEnabled = new();
        private readonly TextBox _logDirectory = new();
        private readonly TextBox _logFilePrefix = new();

        public AppSettings Settings { get; private set; }

        public SettingsForm(AppSettings current)
        {
            ArgumentNullException.ThrowIfNull(current);
            Settings = current;

            Text = "Настройки";
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            ClientSize = new Size(780, 700);
            Font = new Font("Segoe UI", 9F);
            AutoScaleMode = AutoScaleMode.Font;

            BuildUi();
            LoadValues(current);
        }

        private void BuildUi()
        {
            var root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 4,
                Padding = new Padding(8)
            };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            ConfigureNumeric(_failThreshold, 1, int.MaxValue);
            ConfigureNumeric(_windowMinutes, 1, 525600);
            ConfigureNumeric(_successAlertWindow, 1, 525600);
            ConfigureNumeric(_blockDuration, 1, 525600);
            ConfigureNumeric(_shutdownDelay, 0, int.MaxValue);

            _actionType.DropDownStyle = ComboBoxStyle.DropDownList;
            _actionType.Items.AddRange(Enum.GetNames<RdpActionType>().Cast<object>().ToArray());

            _whiteList.Multiline = true;
            _whiteList.ScrollBars = ScrollBars.Both;
            _whiteList.WordWrap = false;
            _whiteList.Height = 70;

            _failureLogonTypes.Dock = DockStyle.Fill;
            _successLogonTypes.Dock = DockStyle.Fill;
            _loggingEnabled.Text = "Включить запись в файл";
            _loggingEnabled.AutoSize = true;

            var actionGroup = CreateGroup("Реакция на атаку");
            AddRow(actionGroup, "Действие при срабатывании:", _actionType);
            AddRow(actionGroup, "Порог неудачных попыток:", _failThreshold);
            AddRow(actionGroup, "Окно подсчёта, мин:", _windowMinutes);
            AddRow(actionGroup, "Окно оповещения об успехе, мин:", _successAlertWindow);
            AddRow(actionGroup, "Длительность блокировки IP, мин:", _blockDuration);
            AddRow(actionGroup, "Задержка выключения, сек:", _shutdownDelay);
            AddRow(actionGroup, "Имя адаптера (NetworkDisable):", _networkAdapterName);
            root.Controls.Add(actionGroup, 0, 0);

            var accessGroup = CreateGroup("Белый список и типы входа");
            AddRow(accessGroup, "Белый список (IP/CIDR/LOCAL):", _whiteList);
            AddRow(accessGroup, "Типы неудачных входов:", _failureLogonTypes);
            AddRow(accessGroup, "Типы успешных входов:", _successLogonTypes);
            AddHint(
                accessGroup,
                "Типы входа — числа через запятую: 2 — консоль, 3 — сетевой/NLA, 7 — разблокировка, 10 — RDP, 11 — кэшированный.");
            root.Controls.Add(accessGroup, 0, 1);

            var loggingGroup = CreateGroup("Логирование");
            AddRow(loggingGroup, "Запись в файл:", _loggingEnabled);
            AddRow(loggingGroup, "Каталог логов (пусто — ProgramData):", _logDirectory);
            AddRow(loggingGroup, "Префикс файла:", _logFilePrefix);
            root.Controls.Add(loggingGroup, 0, 2);

            var buttonPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.RightToLeft,
                AutoSize = true,
                WrapContents = false,
                Padding = new Padding(0, 8, 0, 0)
            };

            var saveButton = new Button { Text = "Сохранить", AutoSize = true, MinimumSize = new Size(110, 30) };
            saveButton.Click += (_, _) => SaveSettings();

            var cancelButton = new Button
            {
                Text = "Отмена",
                AutoSize = true,
                MinimumSize = new Size(100, 30),
                DialogResult = DialogResult.Cancel
            };

            buttonPanel.Controls.Add(saveButton);
            buttonPanel.Controls.Add(cancelButton);
            root.Controls.Add(buttonPanel, 0, 3);

            AcceptButton = saveButton;
            CancelButton = cancelButton;
            Controls.Add(root);
        }

        private static void ConfigureNumeric(NumericUpDown control, int minimum, int maximum)
        {
            control.Minimum = minimum;
            control.Maximum = maximum;
            control.Increment = 1;
            control.DecimalPlaces = 0;
            control.Dock = DockStyle.Fill;
        }

        private static GroupBox CreateGroup(string title)
        {
            var layout = new TableLayoutPanel
            {
                Name = "layout",
                Dock = DockStyle.Fill,
                AutoSize = true,
                ColumnCount = 2,
                Padding = new Padding(6)
            };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

            var group = new GroupBox
            {
                Text = title,
                Dock = DockStyle.Fill,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Padding = new Padding(6)
            };
            group.Controls.Add(layout);
            return group;
        }

        private static void AddRow(GroupBox group, string labelText, Control control)
        {
            var layout = (TableLayoutPanel)group.Controls["layout"]!;
            int row = layout.RowCount++;
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            control.Dock = DockStyle.Fill;
            control.Margin = new Padding(4, 3, 4, 3);

            var label = new Label
            {
                Text = labelText,
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Margin = new Padding(4, 6, 4, 3)
            };

            layout.Controls.Add(label, 0, row);
            layout.Controls.Add(control, 1, row);
        }

        private static void AddHint(GroupBox group, string text)
        {
            var layout = (TableLayoutPanel)group.Controls["layout"]!;
            int row = layout.RowCount++;
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            var label = new Label
            {
                Text = text,
                AutoSize = true,
                ForeColor = SystemColors.GrayText,
                Margin = new Padding(4, 6, 4, 3)
            };
            layout.Controls.Add(label, 0, row);
            layout.SetColumnSpan(label, 2);
        }

        private void LoadValues(AppSettings settings)
        {
            var cfg = settings.RdpMonitor;

            if (AppSettings.TryParseActionType(cfg.ActionType, out RdpActionType actionType))
                _actionType.SelectedItem = actionType.ToString();
            else
                _actionType.SelectedItem = nameof(RdpActionType.FirewallBlock);

            SetNumeric(_failThreshold, cfg.FailThreshold);
            SetNumeric(_windowMinutes, cfg.WindowMinutes);
            SetNumeric(_successAlertWindow, cfg.SuccessAlertWindowMinutes);
            SetNumeric(_blockDuration, cfg.BlockDurationMinutes);
            SetNumeric(_shutdownDelay, cfg.ShutdownDelaySeconds);

            _networkAdapterName.Text = cfg.NetworkAdapterName;
            _whiteList.Text = string.Join(Environment.NewLine, cfg.WhiteList);
            _failureLogonTypes.Text = string.Join(", ", cfg.FailureLogonTypes);
            _successLogonTypes.Text = string.Join(", ", cfg.SuccessLogonTypes);

            _loggingEnabled.Checked = settings.Logging.Enabled;
            _logDirectory.Text = settings.Logging.LogDirectory;
            _logFilePrefix.Text = settings.Logging.FilePrefix;
        }

        private static void SetNumeric(NumericUpDown control, int value)
        {
            decimal clamped = Math.Clamp(value, (int)control.Minimum, (int)control.Maximum);
            control.Value = clamped;
        }

        private void SaveSettings()
        {
            if (!TryBuildSettings(out AppSettings settings, out string error))
            {
                MessageBox.Show(this, "Проверьте настройки:\n\n" + error, "Настройки",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Settings = settings;
            DialogResult = DialogResult.OK;
        }

        private bool TryBuildSettings(out AppSettings settings, out string error)
        {
            settings = new AppSettings();
            error = "";

            if (!TryParseLogonTypes(_failureLogonTypes.Text, out int[] failureTypes, out string failureError))
            {
                error = $"Типы неудачных входов: {failureError}";
                return false;
            }

            if (!TryParseLogonTypes(_successLogonTypes.Text, out int[] successTypes, out string successError))
            {
                error = $"Типы успешных входов: {successError}";
                return false;
            }

            var candidate = new AppSettings
            {
                RdpMonitor = new RdpMonitorConfig
                {
                    WhiteList = ParseList(_whiteList.Text),
                    FailThreshold = (int)_failThreshold.Value,
                    WindowMinutes = (int)_windowMinutes.Value,
                    SuccessAlertWindowMinutes = (int)_successAlertWindow.Value,
                    ShutdownDelaySeconds = (int)_shutdownDelay.Value,
                    BlockDurationMinutes = (int)_blockDuration.Value,
                    ActionType = _actionType.SelectedItem?.ToString() ?? nameof(RdpActionType.FirewallBlock),
                    NetworkAdapterName = _networkAdapterName.Text,
                    FailureLogonTypes = failureTypes,
                    SuccessLogonTypes = successTypes
                },
                Logging = new LoggingConfig
                {
                    Enabled = _loggingEnabled.Checked,
                    LogDirectory = _logDirectory.Text,
                    FilePrefix = _logFilePrefix.Text
                }
            };

            candidate.Normalize();
            var errors = candidate.Validate();
            if (errors.Count > 0)
            {
                error = string.Join(Environment.NewLine, errors);
                return false;
            }

            settings = candidate;
            return true;
        }

        private static string[] ParseList(string text)
            => text.Split(
                    new[] { ',', ';', ' ', '\t', '\r', '\n' },
                    StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

        private static bool TryParseLogonTypes(string text, out int[] types, out string error)
        {
            types = Array.Empty<int>();
            error = "";

            string[] parts = ParseList(text);
            if (parts.Length == 0)
            {
                error = "список не должен быть пустым.";
                return false;
            }

            var values = new List<int>();
            foreach (string part in parts)
            {
                if (!int.TryParse(part, out int value))
                {
                    error = $"не удалось разобрать число \"{part}\".";
                    return false;
                }

                values.Add(value);
            }

            types = values.Distinct().OrderBy(v => v).ToArray();
            return true;
        }
    }
}
