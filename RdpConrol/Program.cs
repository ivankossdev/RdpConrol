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

            using var mutex = new Mutex(true, @"Local\RdpConrol.SingleInstance", out bool createdNew);
            if (!createdNew)
            {
                MessageBox.Show("RdpConrol уже запущен.", "RDP Monitor",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            Application.Run(new MainForm());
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
