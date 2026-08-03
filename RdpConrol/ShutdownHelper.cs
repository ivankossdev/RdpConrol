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
    }
}