using System.Diagnostics;
using System.Globalization;

namespace RdpMonitorApp
{
    public static class ShutdownHelper
    {
        private const int PowerShellTimeoutMs = 15_000;
        private const string AdapterNameVariable = "RDP_CONROL_ADAPTER_NAME";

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
            const string script =
                "$ErrorActionPreference = 'Stop'; " +
                "$name = $env:" + AdapterNameVariable + "; " +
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
            const string script =
                "$ErrorActionPreference = 'Stop'; " +
                "$name = $env:" + AdapterNameVariable + "; " +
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
            try
            {
                var psi = new ProcessStartInfo("powershell.exe")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardError = true,
                    RedirectStandardOutput = true
                };
                psi.ArgumentList.Add("-NoProfile");
                psi.ArgumentList.Add("-NonInteractive");
                psi.ArgumentList.Add("-Command");
                psi.ArgumentList.Add(script);
                if (!string.IsNullOrWhiteSpace(adapterName))
                    psi.Environment[AdapterNameVariable] = adapterName;

                using var process = Process.Start(psi);
                if (process == null)
                {
                    Console.WriteLine($"Не удалось запустить PowerShell при {operation}.");
                    return false;
                }

                var stdoutTask = process.StandardOutput.ReadToEndAsync();
                var stderrTask = process.StandardError.ReadToEndAsync();

                if (!process.WaitForExit(PowerShellTimeoutMs))
                {
                    try
                    {
                        process.Kill(entireProcessTree: true);
                    }
                    catch (Exception)
                    {
                        // Процесс уже завершился.
                    }

                    Console.WriteLine($"Операция «{operation}» не завершилась за {PowerShellTimeoutMs / 1000} сек.");
                    return false;
                }

                string error = stderrTask.GetAwaiter().GetResult().Trim();
                _ = stdoutTask.GetAwaiter().GetResult();

                if (process.ExitCode != 0)
                {
                    string details = string.IsNullOrEmpty(error) ? $"код {process.ExitCode}" : error;
                    Console.WriteLine($"Ошибка при {operation}: {details}");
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
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при {operation}: {ex.Message}");
                return false;
            }
        }
    }
}
