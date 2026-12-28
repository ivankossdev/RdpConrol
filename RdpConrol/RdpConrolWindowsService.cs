using System.ServiceProcess;

namespace RdpMonitorApp
{
    internal sealed class RdpConrolWindowsService : ServiceBase
    {
        private readonly ServiceLogBuffer _log;
        private MonitorHost? _host;
        private ControlPipeServer? _pipeServer;

        public RdpConrolWindowsService(ServiceLogBuffer log)
        {
            ArgumentNullException.ThrowIfNull(log);
            _log = log;
            ServiceName = ControlProtocol.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            RequestAdditionalTime(120_000);

            MonitorHost? host = null;
            try
            {
                host = new MonitorHost(_log);
                host.Start();
                _host = host;
                _pipeServer = new ControlPipeServer(host);
            }
            catch (Exception ex)
            {
                ServiceDiagnostics.Write($"Ошибка запуска службы: {ex}");
                _log.AddLine($"Ошибка запуска службы: {ex.Message}");
                _pipeServer?.Dispose();
                _pipeServer = null;
                (host ?? _host)?.Dispose();
                _host = null;
                throw;
            }
        }

        protected override void OnStop()
        {
            RequestAdditionalTime(120_000);

            try
            {
                _pipeServer?.Dispose();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка остановки IPC: {ex.Message}");
            }
            finally
            {
                _pipeServer = null;
            }

            try
            {
                _host?.Dispose();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Ошибка остановки мониторинга: {ex.Message}");
            }
            finally
            {
                _host = null;
            }
        }

        protected override void OnShutdown()
        {
            OnStop();
            base.OnShutdown();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _pipeServer?.Dispose();
                _pipeServer = null;
                _host?.Dispose();
                _host = null;
            }

            base.Dispose(disposing);
        }
    }
}
