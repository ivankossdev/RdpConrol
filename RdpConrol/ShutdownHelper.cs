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

        public static void DisableNetwork(string adapterName = null)
        {
            try
            {
                string script;
                if (string.IsNullOrEmpty(adapterName))
                {
                    // Отключаем все активные сетевые адаптеры (кроме loopback)
                    script = "Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and $_.InterfaceDescription -notlike '*loopback*'} | Disable-NetAdapter -Confirm:$false";
                }
                else
                {
                    script = $"Disable-NetAdapter -Name \"{adapterName}\" -Confirm:$false";
                }

                var process = Process.Start("powershell", $"-Command \"{script}\"");
                process?.WaitForExit(5000);
                Console.WriteLine($"Сетевые адаптеры отключены {(string.IsNullOrEmpty(adapterName) ? "(все активные, кроме loopback)" : adapterName)}.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка при отключении сети: {ex.Message}");
            }
        }

        public static void EnableNetwork(string adapterName = null)
        {
            // Можно добавить для восстановления, но в данной версии не используется
            try
            {
                string script;
                if (string.IsNullOrEmpty(adapterName))
                    script = "Get-NetAdapter | Where-Object {$_.Status -eq 'Disabled'} | Enable-NetAdapter -Confirm:$false";
                else
                    script = $"Enable-NetAdapter -Name \"{adapterName}\" -Confirm:$false";

                var process = Process.Start("powershell", $"-Command \"{script}\"");
                process?.WaitForExit(5000);
                Console.WriteLine($"Сетевые адаптеры включены.");
            }
            catch { /* ignore */ }
        }
    }
}