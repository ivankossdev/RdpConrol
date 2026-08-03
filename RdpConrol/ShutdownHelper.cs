using System;
using System.Diagnostics;

namespace RdpMonitorApp
{
    public static class ShutdownHelper
    {
        public static void Shutdown(int delaySeconds, string reason = "Обнаружена брут-атака RDP")
        {
            try
            {
                Process.Start("shutdown", $"/s /t {delaySeconds} /c \"{reason}\"");
                Console.WriteLine($"Команда выключения отправлена (задержка {delaySeconds} сек).");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при выключении: {ex.Message}");
            }
        }

        public static bool DisableNetwork(string adapterName = null)
        {
            try
            {
                string script;
                if (string.IsNullOrEmpty(adapterName))
                {
                    script = "Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*loopback*'} | Disable-NetAdapter -Confirm:$false";
                }
                else
                {
                    script = $"Disable-NetAdapter -Name '{adapterName}' -Confirm:$false";
                }

                var psi = new ProcessStartInfo("powershell")
                {
                    Arguments = $"-Command \"{script}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardError = true,
                    RedirectStandardOutput = true
                };

                using var process = Process.Start(psi);
                process?.WaitForExit(5000);

                string error = process?.StandardError.ReadToEnd() ?? "";
                if (!string.IsNullOrEmpty(error))
                {
                    Console.WriteLine($"Ошибка при отключении сети: {error}");
                    return false;
                }

                Console.WriteLine($"Сетевые адаптеры отключены {(string.IsNullOrEmpty(adapterName) ? "(все активные, кроме loopback)" : adapterName)}.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при отключении сети: {ex.Message}");
                return false;
            }
        }

        public static bool EnableNetwork(string adapterName = null)
        {
            try
            {
                string script;
                if (string.IsNullOrEmpty(adapterName))
                {
                    script = "Get-NetAdapter | Where-Object {$_.Status -eq 'Disabled'} | Enable-NetAdapter -Confirm:$false";
                }
                else
                {
                    script = $"Enable-NetAdapter -Name '{adapterName}' -Confirm:$false";
                }

                var psi = new ProcessStartInfo("powershell")
                {
                    Arguments = $"-Command \"{script}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardError = true,
                    RedirectStandardOutput = true
                };

                using var process = Process.Start(psi);
                process?.WaitForExit(5000);
                string error = process?.StandardError.ReadToEnd() ?? "";
                if (!string.IsNullOrEmpty(error))
                {
                    Console.WriteLine($"Ошибка при включении сети: {error}");
                    return false;
                }
                Console.WriteLine($"Сетевые адаптеры включены {(string.IsNullOrEmpty(adapterName) ? "(все ранее отключенные)" : adapterName)}.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при включении сети: {ex.Message}");
                return false;
            }
        }
    }
}