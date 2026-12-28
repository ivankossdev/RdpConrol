namespace RdpMonitorApp
{
    /// <summary>
    /// Операции над правилами Windows Firewall, изолированные в интерфейс,
    /// чтобы FirewallBlocker можно было тестировать без реальных правил и прав администратора.
    /// </summary>
    internal interface IFirewallRuleOperations
    {
        bool EnsureRule(string ip, string ruleName, out string error);
        bool IsRuleValid(string ip, string ruleName);
        bool RemoveRule(string ruleName, out string error);
        bool RemoveAllRules(out string error);
    }

    internal sealed class PowerShellFirewallRuleOperations : IFirewallRuleOperations
    {
        private const string RulePrefix = "RdpConrol_Block_";
        private const string BlockIpVariable = "RDP_CONROL_BLOCK_IP";
        private const string RuleNameVariable = "RDP_CONROL_FIREWALL_RULE";
        private const int PowerShellTimeoutMs = 15_000;

        public bool EnsureRule(string ip, string ruleName, out string error)
        {
            const string script = """
                $ErrorActionPreference = 'Stop'
                $name = $env:RDP_CONROL_FIREWALL_RULE
                $ip = $env:RDP_CONROL_BLOCK_IP
                $existing = @(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)
                if ($existing.Count -gt 0) {
                    $existing | Remove-NetFirewallRule -ErrorAction Stop
                }
                New-NetFirewallRule -Name $name -DisplayName "RdpConrol Block $ip" `
                    -Description "Temporary block created by RdpConrol" `
                    -Direction Inbound -Action Block -RemoteAddress $ip -Profile Any -Enabled True | Out-Null
                $rule = Get-NetFirewallRule -Name $name -ErrorAction Stop
                if (-not $rule.Enabled -or [string]$rule.Action -ne 'Block' -or [string]$rule.Direction -ne 'Inbound') {
                    throw "Созданное правило Windows Firewall неактивно или имеет неверные параметры."
                }
                $remote = @($rule | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress)
                if ($remote -notcontains $ip) {
                    throw "Созданное правило Windows Firewall не содержит удалённый адрес $ip."
                }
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

        public bool IsRuleValid(string ip, string ruleName)
        {
            const string script = """
                $ErrorActionPreference = 'Stop'
                $name = $env:RDP_CONROL_FIREWALL_RULE
                $ip = $env:RDP_CONROL_BLOCK_IP
                $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
                if ($null -eq $rule) { exit 2 }
                if (-not $rule.Enabled -or [string]$rule.Action -ne 'Block' -or [string]$rule.Direction -ne 'Inbound') { exit 3 }
                $remote = @($rule | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress)
                if ($remote -notcontains $ip) { exit 4 }
                exit 0
                """;

            var environment = new Dictionary<string, string>
            {
                [BlockIpVariable] = ip,
                [RuleNameVariable] = ruleName
            };

            return PowerShellRunner.TryRunWithEnvironment(script, environment, out _, out _, PowerShellTimeoutMs);
        }

        public bool RemoveRule(string ruleName, out string error)
        {
            // Получаем правило через Where-Object, а не через -Name:
            // отсутствие правила не должно быть ошибкой, а отказ в доступе — должен.
            const string script = """
                $ErrorActionPreference = 'Stop'
                $name = $env:RDP_CONROL_FIREWALL_RULE
                $rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -eq $name })
                if ($rules.Count -gt 0) {
                    $rules | Remove-NetFirewallRule -ErrorAction Stop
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

        public bool RemoveAllRules(out string error)
        {
            string script = $$"""
                $ErrorActionPreference = 'Stop'
                $rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -like '{{RulePrefix}}*' })
                if ($rules.Count -gt 0) {
                    $rules | Remove-NetFirewallRule -ErrorAction Stop
                }
                exit 0
                """;

            if (!PowerShellRunner.TryRun(script, out _, out error, PowerShellTimeoutMs))
            {
                if (string.IsNullOrEmpty(error))
                    error = "не удалось удалить старые правила Windows Firewall";
                return false;
            }

            error = "";
            return true;
        }
    }
}
