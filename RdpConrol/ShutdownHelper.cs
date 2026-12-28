using System.Diagnostics;
using System.Globalization;

namespace RdpMonitorApp
{
    public static class ShutdownHelper
    {
        public static bool Shutdown(int delaySeconds, string reason = "Обнаружена брут-атака RDP")
        {
            if (delaySeconds < 0)
                delaySeconds = 0;

            try
            {
                var psi = new ProcessStartInfo("shutdown.exe")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                psi.ArgumentList.Add("/s");
                psi.ArgumentList.Add("/t");
                psi.ArgumentList.Add(delaySeconds.ToString(CultureInfo.InvariantCulture));
                psi.ArgumentList.Add("/c");
                psi.ArgumentList.Add(reason);

                using var process = Process.Start(psi);
                if (process == null)
                {
                    Console.WriteLine("Не удалось запустить shutdown.exe.");
                    return false;
                }

                if (!process.WaitForExit(10_000))
                {
                    Console.WriteLine("Команда выключения не завершилась за отведённое время.");
                    return false;
                }

                if (process.ExitCode != 0)
                {
                    Console.WriteLine($"Ошибка при выключении: код {process.ExitCode}.");
                    return false;
                }

                Console.WriteLine($"Команда выключения отправлена (задержка {delaySeconds} сек).");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при выключении: {ex.Message}");
                return false;
            }
        }

        public static bool DisableNetwork(string? adapterName = null)
        {
            string script =
                "$ErrorActionPreference = 'Stop'; " +
                "$name = $env:" + PowerShellRunner.AdapterNameVariable + "; " +
                "if ([string]::IsNullOrWhiteSpace($name)) { " +
                "  Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*loopback*' } " +
                "    | Disable-NetAdapter -Confirm:$false -ErrorAction Stop " +
                "} else { " +
                "  $adapter = Get-NetAdapter -Name $name -ErrorAction Stop; " +
                "  if ($adapter.Status -ne 'Disabled') { " +
                "    Disable-NetAdapter -InputObject $adapter -Confirm:$false -ErrorAction Stop " +
                "  } " +
                "}";

            return RunPowerShell(script, adapterName, "отключении сети");
        }

        public static bool EnableNetwork(string? adapterName = null)
        {
            string script =
                "$ErrorActionPreference = 'Stop'; " +
                "$name = $env:" + PowerShellRunner.AdapterNameVariable + "; " +
                "if ([string]::IsNullOrWhiteSpace($name)) { " +
                "  Get-NetAdapter | Where-Object { $_.Status -eq 'Disabled' } " +
                "    | Enable-NetAdapter -Confirm:$false -ErrorAction Stop " +
                "} else { " +
                "  $adapter = Get-NetAdapter -Name $name -ErrorAction Stop; " +
                "  if ($adapter.Status -eq 'Disabled') { " +
                "    Enable-NetAdapter -InputObject $adapter -Confirm:$false -ErrorAction Stop " +
                "  } " +
                "}";

            return RunPowerShell(script, adapterName, "включении сети");
        }

        private static bool RunPowerShell(string script, string? adapterName, string operation)
        {
            Dictionary<string, string>? environment = null;
            if (!string.IsNullOrWhiteSpace(adapterName))
            {
                environment = new Dictionary<string, string>
                {
                    [PowerShellRunner.AdapterNameVariable] = adapterName
                };
            }

            if (!PowerShellRunner.TryRunWithEnvironment(script, environment, out _, out string error))
            {
                Console.WriteLine($"Ошибка при {operation}: {(string.IsNullOrEmpty(error) ? "неизвестная ошибка" : error)}");
                return false;
            }

            if (!string.IsNullOrEmpty(error))
                Console.WriteLine($"Предупреждение PowerShell при {operation}: {error}");

            Console.WriteLine(operation switch
            {
                "отключении сети" => $"Сетевые адаптеры отключены {(string.IsNullOrWhiteSpace(adapterName) ? "(все активные, кроме loopback)" : adapterName)}.",
                "включении сети" => $"Сетевые адаптеры включены {(string.IsNullOrWhiteSpace(adapterName) ? "(все отключённые)" : adapterName)}.",
                _ => $"Операция «{operation}» завершена."
            });
            return true;
        }
    }
}
