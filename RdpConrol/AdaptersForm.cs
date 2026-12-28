using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace RdpMonitorApp
{
    internal sealed class AdaptersForm : Form
    {
        private readonly string _configuredAdapterName;
        private readonly Label _infoLabel = new();
        private readonly DataGridView _grid = new();
        private readonly Button _closeButton = new();

        public AdaptersForm(string? configuredAdapterName)
        {
            _configuredAdapterName = configuredAdapterName?.Trim() ?? "";

            Text = "Сетевые адаптеры";
            StartPosition = FormStartPosition.CenterParent;
            MinimizeBox = false;
            ShowInTaskbar = false;
            MinimumSize = new Size(820, 420);
            Size = new Size(1120, 520);
            Font = new Font("Segoe UI", 9F);
            AutoScaleMode = AutoScaleMode.Font;

            BuildUi();
            Load += (_, _) => ReloadAdapters();
        }

        private void BuildUi()
        {
            var root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 3,
                Padding = new Padding(8)
            };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            _infoLabel.Dock = DockStyle.Fill;
            _infoLabel.AutoSize = false;
            _infoLabel.Height = 38;
            _infoLabel.TextAlign = ContentAlignment.MiddleLeft;
            _infoLabel.Text = "Загрузка списка адаптеров...";
            _infoLabel.Margin = new Padding(0, 0, 0, 8);
            root.Controls.Add(_infoLabel, 0, 0);

            _grid.Dock = DockStyle.Fill;
            _grid.ReadOnly = true;
            _grid.AllowUserToAddRows = false;
            _grid.AllowUserToDeleteRows = false;
            _grid.AllowUserToResizeRows = false;
            _grid.RowHeadersVisible = false;
            _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            _grid.MultiSelect = false;
            _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            _grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
            _grid.ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText;
            _grid.BackgroundColor = SystemColors.Window;
            _grid.BorderStyle = BorderStyle.FixedSingle;
            _grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(246, 248, 250);
            _grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 9F, FontStyle.Bold);

            var nameColumn = new DataGridViewTextBoxColumn
            {
                Name = "name",
                HeaderText = "Имя",
                ReadOnly = true,
                FillWeight = 16f
            };
            var statusColumn = new DataGridViewTextBoxColumn
            {
                Name = "status",
                HeaderText = "Состояние",
                ReadOnly = true,
                FillWeight = 18f
            };
            var descriptionColumn = new DataGridViewTextBoxColumn
            {
                Name = "description",
                HeaderText = "Описание",
                ReadOnly = true,
                FillWeight = 34f
            };
            descriptionColumn.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            var speedColumn = new DataGridViewTextBoxColumn
            {
                Name = "speed",
                HeaderText = "Скорость",
                ReadOnly = true,
                FillWeight = 12f
            };
            speedColumn.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter;
            var ipColumn = new DataGridViewTextBoxColumn
            {
                Name = "ip",
                HeaderText = "IPv4-адреса",
                ReadOnly = true,
                FillWeight = 28f
            };
            ipColumn.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            var configuredColumn = new DataGridViewTextBoxColumn
            {
                Name = "configured",
                HeaderText = "В конфигурации",
                ReadOnly = true,
                FillWeight = 10f
            };
            configuredColumn.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter;

            _grid.Columns.AddRange(
                nameColumn,
                statusColumn,
                descriptionColumn,
                speedColumn,
                ipColumn,
                configuredColumn);
            root.Controls.Add(_grid, 0, 1);

            var buttonPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.RightToLeft,
                AutoSize = true,
                WrapContents = false,
                Padding = new Padding(0, 8, 0, 0)
            };

            _closeButton.Text = "Закрыть";
            _closeButton.AutoSize = true;
            _closeButton.MinimumSize = new Size(100, 30);
            _closeButton.Click += (_, _) => Close();

            var refreshButton = new Button
            {
                Text = "Обновить",
                AutoSize = true,
                MinimumSize = new Size(100, 30)
            };
            refreshButton.Click += (_, _) => ReloadAdapters();

            buttonPanel.Controls.Add(_closeButton);
            buttonPanel.Controls.Add(refreshButton);
            root.Controls.Add(buttonPanel, 0, 2);

            CancelButton = _closeButton;
            Controls.Add(root);
        }

        private void ReloadAdapters()
        {
            IReadOnlyList<NetworkAdapterInfo> adapters;
            try
            {
                adapters = NetworkAdapterHelper.GetAdapters();
            }
            catch (Exception ex)
            {
                _grid.Rows.Clear();
                _infoLabel.Text = $"Не удалось получить список адаптеров: {ex.Message}";
                return;
            }

            _grid.SuspendLayout();
            try
            {
                _grid.Rows.Clear();
                foreach (var adapter in adapters)
                {
                    bool isConfigured = _configuredAdapterName.Length > 0 &&
                                        adapter.Name.Equals(_configuredAdapterName, StringComparison.OrdinalIgnoreCase);
                    int rowIndex = _grid.Rows.Add(
                        adapter.Name,
                        adapter.Status,
                        adapter.Description,
                        adapter.LinkSpeed,
                        adapter.Ipv4Addresses,
                        isConfigured ? "✓" : "");

                    if (isConfigured)
                        _grid.Rows[rowIndex].DefaultCellStyle.BackColor = Color.FromArgb(225, 242, 228);
                }
            }
            finally
            {
                _grid.ResumeLayout();
            }

            string configuredInfo;
            if (_configuredAdapterName.Length == 0)
            {
                configuredInfo = "NetworkAdapterName не задан — будут отключаться все активные адаптеры.";
            }
            else if (adapters.Any(a => a.Name.Equals(_configuredAdapterName, StringComparison.OrdinalIgnoreCase)))
            {
                configuredInfo = $"Текущий NetworkAdapterName: {_configuredAdapterName}.";
            }
            else
            {
                configuredInfo = $"Текущий NetworkAdapterName: {_configuredAdapterName} — такой адаптер не найден.";
            }

            _infoLabel.Text =
                "Имя адаптера из столбца «Имя» можно указать в appsettings.json → RdpMonitor.NetworkAdapterName.\n" +
                $"Найдено адаптеров: {adapters.Count}. {configuredInfo}";
        }
    }
}
