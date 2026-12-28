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

    public sealed class FirewallHealth
    {
        public bool IsEffective { get; init; }
        public string Summary { get; init; } = "";
        public IReadOnlyList<string> Problems { get; init; } = Array.Empty<string>();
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
        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
        private static readonly JsonSerializerOptions HealthJsonOptions = new() { PropertyNameCaseInsensitive = true };

        private readonly object _lock = new();

        // Все операции, меняющие правила Windows Firewall, должны выполняться
        // последовательно: иначе устаревание правила может удалить только что продлённую блокировку.
        private readonly object _firewallOperationLock = new();
        private readonly IFirewallRuleOperations _rules;
        private readonly Func<FirewallHealth> _healthProvider;
        private readonly string _stateFile;
        private readonly List<BlockedIpInfo> _blocks = new();

        public event Action? BlocksChanged;

        public FirewallBlocker(string? stateFile = null)
            : this(stateFile, new PowerShellFirewallRuleOperations())
        {
        }

        internal FirewallBlocker(
            string? stateFile,
            IFirewallRuleOperations rules,
            Func<FirewallHealth>? healthProvider = null)
        {
            ArgumentNullException.ThrowIfNull(rules);
            _stateFile = string.IsNullOrWhiteSpace(stateFile) ? DefaultStateFile : stateFile;
            _rules = rules;
            _healthProvider = healthProvider ?? GetFirewallHealth;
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

        public FirewallHealth GetFirewallHealth()
        {
            const string script = """
                $ErrorActionPreference = 'Stop'
                $service = (Get-Service -Name MpsSvc).Status.ToString()
                $profiles = @(Get-NetFirewallProfile | ForEach-Object {
                    "$($_.Name)|$($_.Enabled)|$($_.AllowLocalFirewallRules)"
                })
                $connections = @()
                try {
                    $connections = @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object {
                        $_.NetworkCategory.ToString()
                    })
                } catch {
                    $connections = @()
                }
                [pscustomobject]@{
                    Service = $service
                    Connections = ($connections -join ',')
                    Profiles = ($profiles -join ';')
                } | ConvertTo-Json -Compress
                """;

            if (!PowerShellRunner.TryRun(script, out string output, out string error, 10_000))
                return FailedHealth($"не удалось проверить состояние Windows Firewall: {error}");

            try
            {
                var dto = JsonSerializer.Deserialize<FirewallHealthDto>(output, HealthJsonOptions);
                if (dto == null)
                    return FailedHealth("пустой ответ при проверке Windows Firewall");

                var profiles = ParseProfiles(dto.Profiles);
                if (profiles.Count == 0)
                    return FailedHealth("не удалось получить профили Windows Firewall");

                var activeNames = GetRelevantProfileNames(dto.Connections, profiles.Keys);
                var problems = new List<string>();

                if (!string.Equals(dto.Service, "Running", StringComparison.OrdinalIgnoreCase))
                    problems.Add($"служба Windows Firewall (MpsSvc) не запущена (состояние: {dto.Service ?? "неизвестно"})");

                foreach (string name in activeNames)
                {
                    if (!profiles.TryGetValue(name, out var state))
                    {
                        problems.Add($"профиль Windows Firewall «{name}» не найден");
                        continue;
                    }

                    if (!state.Enabled)
                        problems.Add($"профиль Windows Firewall «{name}» выключен");
                    if (state.AllowLocalFirewallRules == false)
                        problems.Add($"профиль Windows Firewall «{name}» запрещает локальные правила (AllowLocalFirewallRules=False)");
                }

                if (problems.Count == 0)
                {
                    return new FirewallHealth
                    {
                        IsEffective = true,
                        Summary = $"Windows Firewall активен (профили: {string.Join(", ", activeNames)})"
                    };
                }

                return new FirewallHealth
                {
                    IsEffective = false,
                    Summary = string.Join("; ", problems),
                    Problems = problems
                };
            }
            catch (Exception ex)
            {
                return FailedHealth($"ошибка разбора состояния Windows Firewall: {ex.Message}");
            }
        }

        private static FirewallHealth FailedHealth(string summary) => new()
        {
            IsEffective = false,
            Summary = summary,
            Problems = new[] { summary }
        };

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

            lock (_firewallOperationLock)
            {
                string ruleName;
                DateTime newUntil;
                bool existed;
                lock (_lock)
                {
                    var now = DateTime.UtcNow;
                    var existing = _blocks.FirstOrDefault(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase));
                    existed = existing != null;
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

                var health = _healthProvider();
                if (!health.IsEffective)
                {
                    error = $"Windows Firewall не применяет локальные правила: {health.Summary}";
                    return false;
                }

                // Для уже активной блокировки не удаляем и не пересоздаём правило:
                // достаточно продлить срок. Правило пересоздаётся только если оно пропало или повреждено.
                if (!existed || !_rules.IsRuleValid(normalized, ruleName))
                {
                    if (!_rules.EnsureRule(normalized, ruleName, out error))
                        return false;
                }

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

            bool changed = false;
            lock (_firewallOperationLock)
            {
                string ruleName;
                lock (_lock)
                {
                    ruleName = _blocks.FirstOrDefault(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase))?.RuleName
                               ?? BuildRuleName(normalized);
                }

                if (!_rules.RemoveRule(ruleName, out error))
                    return false;

                lock (_lock)
                {
                    changed = _blocks.RemoveAll(b => b.Ip.Equals(normalized, StringComparison.OrdinalIgnoreCase)) > 0;
                    if (changed)
                        SaveStateLocked();
                }
            }

            if (changed)
                RaiseBlocksChanged();

            return true;
        }

        public int RemoveExpiredBlocks()
        {
            int removed = 0;
            lock (_firewallOperationLock)
            {
                var now = DateTime.UtcNow;
                List<BlockedIpInfo> expired;
                lock (_lock)
                {
                    expired = _blocks.Where(b => b.BlockedUntilUtc <= now).ToList();
                }

                if (expired.Count == 0)
                    return 0;

                foreach (var block in expired)
                {
                    // Повторно проверяем под блокировкой: блокировка могла быть продлена
                    // или снята до того, как мы получили право на операцию с правилом.
                    lock (_lock)
                    {
                        var current = _blocks.FirstOrDefault(b =>
                            b.RuleName.Equals(block.RuleName, StringComparison.OrdinalIgnoreCase));
                        if (current == null || current.BlockedUntilUtc > now)
                            continue;
                    }

                    if (_rules.RemoveRule(block.RuleName, out string error))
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
                }
            }

            if (removed > 0)
                RaiseBlocksChanged();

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
            bool success = true;
            int activeCount = 0;
            int dropped = 0;

            lock (_firewallOperationLock)
            {
                var now = DateTime.UtcNow;
                List<BlockedIpInfo> active;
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

                if (!_rules.RemoveAllRules(out string cleanupError))
                {
                    success = false;
                    error = cleanupError;
                }

                foreach (var block in active)
                {
                    if (!_rules.EnsureRule(block.Ip, block.RuleName, out string ruleError))
                    {
                        success = false;
                        error = string.IsNullOrEmpty(error) ? ruleError : $"{error}; {block.Ip}: {ruleError}";
                    }
                }

                activeCount = active.Count;
            }

            if (dropped > 0)
                Console.WriteLine($"Активных блокировок было больше лимита {MaxActiveBlocks}; лишние {dropped} удалены.");

            if (activeCount > 0)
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

        private static Dictionary<string, FirewallProfileState> ParseProfiles(string? raw)
        {
            var result = new Dictionary<string, FirewallProfileState>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(raw))
                return result;

            foreach (string entry in raw.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string[] parts = entry.Split('|');
                if (parts.Length < 2)
                    continue;

                string name = parts[0].Trim();
                if (name.Length == 0)
                    continue;

                bool enabled = bool.TryParse(parts[1].Trim(), out bool parsedEnabled) && parsedEnabled;
                bool? allowLocal = null;
                if (parts.Length >= 3 && bool.TryParse(parts[2].Trim(), out bool parsedAllowLocal))
                    allowLocal = parsedAllowLocal;

                result[name] = new FirewallProfileState
                {
                    Enabled = enabled,
                    AllowLocalFirewallRules = allowLocal
                };
            }

            return result;
        }

        private static List<string> GetRelevantProfileNames(string? connections, IEnumerable<string> allProfileNames)
        {
            var names = new List<string>();
            if (!string.IsNullOrWhiteSpace(connections))
            {
                foreach (string rawCategory in connections.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    string? mapped = rawCategory.ToLowerInvariant() switch
                    {
                        "domainauthenticated" => "Domain",
                        "private" => "Private",
                        "public" => "Public",
                        _ => null
                    };

                    if (mapped != null && !names.Contains(mapped, StringComparer.OrdinalIgnoreCase))
                        names.Add(mapped);
                }
            }

            if (names.Count == 0)
                names.AddRange(allProfileNames);

            return names;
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

        private sealed class FirewallHealthDto
        {
            public string? Service { get; set; }
            public string? Connections { get; set; }
            public string? Profiles { get; set; }
        }

        private sealed class FirewallProfileState
        {
            public bool Enabled { get; init; }
            public bool? AllowLocalFirewallRules { get; init; }
        }
    }
}
