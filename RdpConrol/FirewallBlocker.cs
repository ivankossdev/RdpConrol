using System.Net;
using System.Text.Json;

namespace RdpMonitorApp
{
    public sealed class BlockedIpInfo
    {
        public string Ip { get; set; } = "";
        public string RuleName { get; set; } = "";
        public DateTime BlockedUntilUtc { get; set; }
    }

    /// <summary>
    /// Временные блокировки IP через Windows Firewall (New-NetFirewallRule).
    /// Список активных блокировок сохраняется в JSON, чтобы пережить перезапуск приложения.
    /// </summary>
    public sealed class FirewallBlocker
    {
        /// <summary>Максимум одновременно активных правил блокировки, созданных приложением.</summary>
        public const int MaxActiveBlocks = 1_000;

        private const string RulePrefix = "RdpConrol_Block_";
        private const string BlockIpVariable = "RDP_CONROL_BLOCK_IP";
        private const string RuleNameVariable = "RDP_CONROL_FIREWALL_RULE";
        private const int PowerShellTimeoutMs = 15_000;
        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

        private readonly object _lock = new();
        private readonly string _stateFile;
        private readonly List<BlockedIpInfo> _blocks = new();

        public event Action? BlocksChanged;

        public FirewallBlocker(string? stateFile = null)
        {
            _stateFile = string.IsNullOrWhiteSpace(stateFile) ? DefaultStateFile : stateFile;
            LoadState();
        }

        private static string DefaultStateFile
        {
            get
            {
                string root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (string.IsNullOrWhiteSpace(root))
                    root = AppContext.BaseDirectory;
                return Path.Combine(root, "RdpConrol", "firewall-blocked-ips.json");
            }
        }

        public IReadOnlyList<BlockedIpInfo> GetBlocks()
        {
            lock (_lock)
            {
                return _blocks
                    .OrderBy(b => b.BlockedUntilUtc)
                    .Select(Clone)
                    .ToList();
            }
        }

        public bool BlockIp(string ip, TimeSpan duration, out string error)
        {
            error = "";
            string normalized = IpMatcher.Normalize(ip);
            if (normalized == IpMatcher.Local || !IPAddress.TryParse(normalized, out _))
            {
                error = "Локальный или некорректный адрес нельзя заблокировать в Windows Firewall.";
                return false;
            }

            if (duration <= TimeSpan.Zero || duration > TimeSpan.FromDays(3650))
            {
                error = "Недопустимая длительность блокировки.";
                return false;
            }

            string ruleName;
            DateTime newUntil;
            lock (_lock)
            {
                var now = DateTime.UtcNow;
                var existing = _blocks.FirstOrDefault(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase));
                if (existing == null && _blocks.Count(b => b.BlockedUntilUtc > now) >= MaxActiveBlocks)
                {
                    error = $"Достигнут лимит активных блокировок IP ({MaxActiveBlocks}). " +
                            "Новые IP не добавляются, пока не истекут или не будут сняты старые блокировки.";
                    return false;
                }

                ruleName = existing?.RuleName ?? BuildRuleName(normalized);
                newUntil = now.Add(duration);
                if (existing != null && existing.BlockedUntilUtc > newUntil)
                    newUntil = existing.BlockedUntilUtc;
            }

            if (!EnsureRule(normalized, ruleName, out error))
                return false;

            lock (_lock)
            {
                var existing = _blocks.FirstOrDefault(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase));
                if (existing == null)
                {
                    _blocks.Add(new BlockedIpInfo
                    {
                        Ip = normalized,
                        RuleName = ruleName,
                        BlockedUntilUtc = newUntil
                    });
                }
                else
                {
                    existing.RuleName = ruleName;
                    existing.BlockedUntilUtc = newUntil;
                }

                SaveStateLocked();
            }

            RaiseBlocksChanged();
            return true;
        }

        public bool UnblockIp(string ip, out string error)
        {
            error = "";
            string normalized = IpMatcher.Normalize(ip);
            if (normalized == IpMatcher.Local || !IPAddress.TryParse(normalized, out _))
            {
                error = "Некорректный адрес.";
                return false;
            }

            string ruleName;
            lock (_lock)
            {
                ruleName = _blocks.FirstOrDefault(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase))?.RuleName
                           ?? BuildRuleName(normalized);
            }

            if (!RemoveRule(ruleName, out error))
                return false;

            bool changed;
            lock (_lock)
            {
                changed = _blocks.RemoveAll(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase)) > 0;
                if (changed)
                    SaveStateLocked();
            }

            if (changed)
                RaiseBlocksChanged();

            return true;
        }

        public int RemoveExpiredBlocks()
        {
            var now = DateTime.UtcNow;
            List<BlockedIpInfo> expired;
            lock (_lock)
            {
                expired = _blocks.Where(b => b.BlockedUntilUtc <= now).ToList();
            }

            if (expired.Count == 0)
                return 0;

            int removed = 0;
            foreach (var block in expired)
            {
                if (RemoveRule(block.RuleName, out string error))
                {
                    lock (_lock)
                    {
                        if (_blocks.RemoveAll(b => b.RuleName.Equals(block.RuleName, StringComparison.OrdinalIgnoreCase)) > 0)
                            removed++;
                    }
                }
                else
                {
                    Console.WriteLine($"Не удалось снять истёкшую блокировку {block.Ip}: {error}");
                }
            }

            if (removed > 0)
            {
                lock (_lock)
                    SaveStateLocked();
                RaiseBlocksChanged();
            }

            return removed;
        }

        /// <summary>
        /// Убирает истёкшие записи, удаляет все правила RdpConrol и заново
        /// создаёт правила только для ещё активных блокировок. Так очищаются
        /// «сиротские» правила, оставшиеся после аварийного завершения.
        /// </summary>
        public bool CleanupOnStartup(out string error)
        {
            error = "";
            var now = DateTime.UtcNow;
            List<BlockedIpInfo> active;
            int dropped = 0;
            lock (_lock)
            {
                _blocks.RemoveAll(b => b.BlockedUntilUtc <= now);
                if (_blocks.Count > MaxActiveBlocks)
                {
                    var kept = _blocks
                        .OrderBy(b => b.BlockedUntilUtc)
                        .Take(MaxActiveBlocks)
                        .ToList();
                    dropped = _blocks.Count - kept.Count;
                    _blocks.Clear();
                    _blocks.AddRange(kept);
                }

                SaveStateLocked();
                active = _blocks.Select(Clone).ToList();
            }

            if (dropped > 0)
                Console.WriteLine($"Активных блокировок было больше лимита {MaxActiveBlocks}; лишние {dropped} удалены.");

            const string removeAllScript = """
                $ErrorActionPreference = 'Stop'
                $rules = @(Get-NetFirewallRule -Name 'RdpConrol_Block_*' -ErrorAction SilentlyContinue)
                if ($rules.Count -gt 0) {
                    $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                }
                exit 0
                """;

            bool success = true;
            if (!PowerShellRunner.TryRun(removeAllScript, out _, out string cleanupError, PowerShellTimeoutMs))
            {
                success = false;
                error = cleanupError;
            }

            foreach (var block in active)
            {
                if (!EnsureRule(block.Ip, block.RuleName, out string ruleError))
                {
                    success = false;
                    error = string.IsNullOrEmpty(error) ? ruleError : $"{error}; {block.Ip}: {ruleError}";
                }
            }

            if (active.Count > 0)
                RaiseBlocksChanged();

            return success;
        }

        private static BlockedIpInfo Clone(BlockedIpInfo block) => new()
        {
            Ip = block.Ip,
            RuleName = block.RuleName,
            BlockedUntilUtc = block.BlockedUntilUtc
        };

        private static string BuildRuleName(string ip)
        {
            string sanitized = new string(ip.Select(ch =>
                char.IsLetterOrDigit(ch) || ch == '.' || ch == '-' ? ch : '_').ToArray());
            return RulePrefix + sanitized;
        }

        private static bool EnsureRule(string ip, string ruleName, out string error)
        {
            const string script = """
                $ErrorActionPreference = 'Stop'
                $name = $env:RDP_CONROL_FIREWALL_RULE
                $ip = $env:RDP_CONROL_BLOCK_IP
                $existing = @(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)
                if ($existing.Count -gt 0) {
                    $existing | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                }
                New-NetFirewallRule -Name $name -DisplayName "RdpConrol Block $ip" `
                    -Description "Temporary block created by RdpConrol" `
                    -Direction Inbound -Action Block -RemoteAddress $ip -Profile Any -Enabled True | Out-Null
                exit 0
                """;

            var environment = new Dictionary<string, string>
            {
                [BlockIpVariable] = ip,
                [RuleNameVariable] = ruleName
            };

            if (!PowerShellRunner.TryRunWithEnvironment(script, environment, out _, out error, PowerShellTimeoutMs))
            {
                if (string.IsNullOrEmpty(error))
                    error = "не удалось создать правило Windows Firewall";
                return false;
            }

            error = "";
            return true;
        }

        private static bool RemoveRule(string ruleName, out string error)
        {
            const string script = """
                $ErrorActionPreference = 'Stop'
                $name = $env:RDP_CONROL_FIREWALL_RULE
                $rules = @(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)
                if ($rules.Count -gt 0) {
                    $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                }
                exit 0
                """;

            var environment = new Dictionary<string, string>
            {
                [RuleNameVariable] = ruleName
            };

            if (!PowerShellRunner.TryRunWithEnvironment(script, environment, out _, out error, PowerShellTimeoutMs))
            {
                if (string.IsNullOrEmpty(error))
                    error = "не удалось удалить правило Windows Firewall";
                return false;
            }

            error = "";
            return true;
        }

        private void LoadState()
        {
            try
            {
                if (!File.Exists(_stateFile))
                    return;

                string json = File.ReadAllText(_stateFile);
                var items = JsonSerializer.Deserialize<List<BlockedIpInfo>>(json) ?? new List<BlockedIpInfo>();

                lock (_lock)
                {
                    _blocks.Clear();
                    foreach (var item in items)
                    {
                        string normalized = IpMatcher.Normalize(item.Ip);
                        if (normalized == IpMatcher.Local || !IPAddress.TryParse(normalized, out _))
                            continue;

                        string ruleName = string.IsNullOrWhiteSpace(item.RuleName)
                            ? BuildRuleName(normalized)
                            : item.RuleName;

                        if (_blocks.Any(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase)))
                            continue;

                        _blocks.Add(new BlockedIpInfo
                        {
                            Ip = normalized,
                            RuleName = ruleName,
                            BlockedUntilUtc = item.BlockedUntilUtc
                        });
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Не удалось прочитать список заблокированных IP: {ex.Message}");
            }
        }

        private void SaveStateLocked()
        {
            try
            {
                string? directory = Path.GetDirectoryName(_stateFile);
                if (!string.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);

                string tempFile = _stateFile + ".tmp";
                File.WriteAllText(tempFile, JsonSerializer.Serialize(_blocks, JsonOptions));
                File.Move(tempFile, _stateFile, overwrite: true);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Не удалось сохранить список заблокированных IP: {ex.Message}");
            }
        }

        private void RaiseBlocksChanged()
        {
            try
            {
                BlocksChanged?.Invoke();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка обработчика изменения блокировок: {ex.Message}");
            }
        }
    }
}
