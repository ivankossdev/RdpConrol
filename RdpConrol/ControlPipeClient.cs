using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace RdpMonitorApp
{
    internal sealed class ControlPipeClient
    {
        private readonly string _pipeName;

        public ControlPipeClient(string? pipeName = null)
        {
            _pipeName = string.IsNullOrWhiteSpace(pipeName) ? ControlProtocol.PipeName : pipeName;
        }

        public async Task<ControlResponse> SendAsync(
            ControlRequest request,
            TimeSpan connectTimeout,
            TimeSpan responseTimeout,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);

            using var pipe = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                connectCts.CancelAfter(connectTimeout);
                try
                {
                    await pipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new TimeoutException("Служба RdpConrol не отвечает.");
                }
            }

            using var responseCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            responseCts.CancelAfter(responseTimeout);

            try
            {
                using var reader = new StreamReader(pipe, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, 4096, leaveOpen: true);
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };

                string json = JsonSerializer.Serialize(request, ControlProtocol.JsonOptions);
                await writer.WriteAsync((json + "\n").AsMemory(), responseCts.Token).ConfigureAwait(false);
                await writer.FlushAsync(responseCts.Token).ConfigureAwait(false);

                string? line = await reader.ReadLineAsync(responseCts.Token).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line))
                    throw new IOException("Служба закрыла соединение без ответа.");

                return JsonSerializer.Deserialize<ControlResponse>(line, ControlProtocol.JsonOptions)
                       ?? throw new IOException("Пустой ответ службы.");
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("Служба RdpConrol не ответила вовремя.");
            }
        }
    }
}
