using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace RdpMonitorApp
{
    /// <summary>
    /// Именованный канал, через который панель управления запрашивает состояние
    /// и меняет настройки службы. Доступ разрешён только SYSTEM и Administrators.
    /// </summary>
    internal sealed class ControlPipeServer : IDisposable
    {
        private static readonly PipeSecurity ServerPipeSecurity = CreatePipeSecurity();

        private readonly IControlHandler _host;
        private readonly PipeSecurity _pipeSecurity;
        private readonly string _pipeName;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _task;
        private bool _disposed;

        public ControlPipeServer(IControlHandler host, PipeSecurity? pipeSecurity = null, string? pipeName = null)
        {
            ArgumentNullException.ThrowIfNull(host);
            _host = host;
            _pipeSecurity = pipeSecurity ?? ServerPipeSecurity;
            _pipeName = string.IsNullOrWhiteSpace(pipeName) ? ControlProtocol.PipeName : pipeName;
            _task = Task.Run(RunAsync);
        }

        private async Task RunAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    await using var pipe = NamedPipeServerStreamAcl.Create(
                        _pipeName,
                        PipeDirection.InOut,
                        1,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        4096,
                        4096,
                        _pipeSecurity);

                    await pipe.WaitForConnectionAsync(_cts.Token).ConfigureAwait(false);
                    await HandleConnectionAsync(pipe, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    if (_cts.IsCancellationRequested)
                        break;

                    _host.Log.AddLine($"Ошибка канала управления: {ex.Message}");
                    try
                    {
                        await Task.Delay(500, _cts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }
        }

        private async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken ct)
        {
            using var reader = new StreamReader(pipe, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, 4096, leaveOpen: true);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };

            string? line;
            try
            {
                line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            ControlResponse response;
            if (string.IsNullOrWhiteSpace(line))
            {
                response = new ControlResponse { Success = false, Error = "Пустой запрос." };
            }
            else
            {
                try
                {
                    ControlRequest? request = JsonSerializer.Deserialize<ControlRequest>(line, ControlProtocol.JsonOptions);
                    response = request == null
                        ? new ControlResponse { Success = false, Error = "Пустой запрос." }
                        : _host.HandleRequest(request);
                }
                catch (Exception ex)
                {
                    response = new ControlResponse { Success = false, Error = $"Ошибка запроса: {ex.Message}" };
                }
            }

            try
            {
                string json = JsonSerializer.Serialize(response, ControlProtocol.JsonOptions);
                await writer.WriteLineAsync(json.AsMemory(), ct).ConfigureAwait(false);
                await writer.FlushAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
        }

        private static PipeSecurity CreatePipeSecurity()
        {
            var security = new PipeSecurity();
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            return security;
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            _cts.Cancel();
            try
            {
                _task.Wait(TimeSpan.FromSeconds(30));
            }
            catch (Exception)
            {
                // Служба останавливается; поток канала больше не нужен.
            }

            _cts.Dispose();
        }
    }
}
