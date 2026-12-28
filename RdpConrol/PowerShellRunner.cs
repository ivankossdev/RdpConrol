using System.Diagnostics;

namespace RdpMonitorApp
{
    /// <summary>
    /// Общий запуск powershell.exe с тайм-аутом и перехватом stdout/stderr.
    /// </summary>
    internal static class PowerShellRunner
    {
        public const string AdapterNameVariable = "RDP_CONROL_ADAPTER_NAME";
        private const int DefaultTimeoutMs = 15_000;

        public static bool TryRun(
            string script,
            out string stdout,
            out string stderr,
            int timeoutMs = DefaultTimeoutMs)
            => TryRunWithEnvironment(script, null, out stdout, out stderr, timeoutMs);

        public static bool TryRunWithEnvironment(
            string script,
            IReadOnlyDictionary<string, string>? environment,
            out string stdout,
            out string stderr,
            int timeoutMs = DefaultTimeoutMs)
        {
            stdout = "";
            stderr = "";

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

                if (environment != null)
                {
                    foreach (var pair in environment)
                        psi.Environment[pair.Key] = pair.Value;
                }

                using var process = Process.Start(psi);
                if (process == null)
                {
                    stderr = "Не удалось запустить powershell.exe.";
                    return false;
                }

                var stdoutTask = process.StandardOutput.ReadToEndAsync();
                var stderrTask = process.StandardError.ReadToEndAsync();

                if (!process.WaitForExit(timeoutMs))
                {
                    try
                    {
                        process.Kill(entireProcessTree: true);
                    }
                    catch (Exception)
                    {
                        // Процесс уже завершился.
                    }

                    stderr = $"Процесс PowerShell не завершился за {timeoutMs / 1000} сек.";
                    return false;
                }

                stdout = stdoutTask.GetAwaiter().GetResult().Trim();
                stderr = stderrTask.GetAwaiter().GetResult().Trim();

                if (process.ExitCode != 0)
                {
                    if (string.IsNullOrEmpty(stderr))
                        stderr = $"Код возврата {process.ExitCode}.";
                    return false;
                }

                return true;
            }
            catch (Exception ex)
            {
                stderr = ex.Message;
                return false;
            }
        }
    }
}
