using System;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

namespace RdpMonitorApp
{
    internal static class Program
    {
        [STAThread]
        private static int Main()
        {
            Application.SetHighDpiMode(HighDpiMode.SystemAware);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (!OperatingSystem.IsWindows())
            {
                MessageBox.Show("RdpConrol поддерживается только в Windows.", "RDP Monitor",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }

            if (!IsAdministrator())
            {
                MessageBox.Show(
                    "Для работы требуются права администратора. Запустите программу от имени администратора.",
                    "RDP Monitor", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }

            // Global\ защищает от второго экземпляра во всех сессиях Windows
            // (в отличие от Local\, который действует только в пределах текущей сессии).
            Mutex mutex;
            bool createdNew;
            try
            {
                mutex = new Mutex(true, @"Global\RdpConrol.SingleInstance", out createdNew);
            }
            catch (UnauthorizedAccessException)
            {
                MessageBox.Show("RdpConrol уже запущен или существующий экземпляр недоступен.",
                    "RDP Monitor", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            using (mutex)
            {
                if (!createdNew)
                {
                    MessageBox.Show("RdpConrol уже запущен.", "RDP Monitor",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 0;
                }

                Application.Run(new MainForm());
            }

            return 0;
        }

        private static bool IsAdministrator()
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
