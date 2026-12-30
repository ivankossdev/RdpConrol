using System;
using System.Linq;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

namespace RdpMonitorApp
{
    internal static class Program
    {
        private const string ServiceArgument = "--service";

        [STAThread]
        private static int Main(string[] args)
        {
            if (IsServiceMode(args))
                return RunService();

            return RunUi();
        }

        private static bool IsServiceMode(string[] args)
            => args.Any(a => string.Equals(a, ServiceArgument, StringComparison.OrdinalIgnoreCase))
               || (!Environment.UserInteractive && OperatingSystem.IsWindows());

        private static int RunService()
        {
            var logBuffer = new ServiceLogBuffer();
            Console.SetOut(logBuffer);
            Console.SetError(logBuffer);

            try
            {
                // SCM не запускает две службы одновременно, но вручную можно
                // запустить второй процесс с --service. Он не должен ни писать
                // в тот же журнал, ни выполнять защитные действия параллельно.
                using var instanceGuard = new ProcessInstanceLease(ControlProtocol.ServiceInstanceLeaseName);
                if (!instanceGuard.IsAcquired)
                {
                    const string message = "Служба RdpConrol уже запущена в другом процессе. Повторный запуск остановлен.";
                    ServiceDiagnostics.Write(message);
                    Console.Error.WriteLine(message);
                    return 1;
                }

                using var service = new RdpConrolWindowsService(logBuffer);
                ServiceBase.Run(service);
                return 0;
            }
            catch (Exception ex)
            {
                ServiceDiagnostics.Write($"Фатальная ошибка службы: {ex}");
                return 1;
            }
        }

        private static int RunUi()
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
                    "Для управления службой требуются права администратора. Запустите программу от имени администратора.",
                    "RDP Monitor", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }

            // Панель управления — отдельный экземпляр; служба при этом может работать постоянно.
            Mutex mutex;
            bool createdNew;
            try
            {
                mutex = new Mutex(true, @"Global\RdpConrol.UI.SingleInstance", out createdNew);
            }
            catch (UnauthorizedAccessException)
            {
                MessageBox.Show("Окно RdpConrol уже открыто или существующий экземпляр недоступен.",
                    "RDP Monitor", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            using (mutex)
            {
                if (!createdNew)
                {
                    MessageBox.Show("Окно RdpConrol уже открыто.", "RDP Monitor",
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
