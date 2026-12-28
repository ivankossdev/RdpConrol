using System;
using System.IO;

namespace RdpMonitorApp
{
    /// <summary>
    /// Потокобезопасный логгер для записи событий в файл с ротацией по дням.
    /// Ошибки файловой системы не должны ронять мониторинг: они выводятся в консоль.
    /// </summary>
    public class EventLogger : IDisposable
    {
        private readonly string _logDirectory;
        private readonly string _filePrefix;
        private readonly object _lock = new();
        private StreamWriter? _writer;
        private string? _currentLogDate;
        private bool _disposed;

        public static string DefaultLogDirectory =>
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "RdpConrol",
                "Logs");

        public EventLogger(string? logDirectory = null, string filePrefix = "RdpMonitor")
        {
            _logDirectory = string.IsNullOrWhiteSpace(logDirectory) ? DefaultLogDirectory : logDirectory;
            _filePrefix = string.IsNullOrWhiteSpace(filePrefix) ? "RdpMonitor" : filePrefix;

            try
            {
                Directory.CreateDirectory(_logDirectory);
                lock (_lock)
                {
                    OpenLogFileForToday();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Файловое логирование недоступно ({_logDirectory}): {ex.Message}");
            }
        }

        private void OpenLogFileForToday()
        {
            string today = DateTime.Now.ToString("yyyy-MM-dd");
            if (_currentLogDate == today && _writer != null)
                return;

            try
            {
                _writer?.Flush();
                _writer?.Dispose();
                _writer = null;

                string logFilePath = Path.Combine(_logDirectory, $"{_filePrefix}_{today}.log");
                var stream = new FileStream(logFilePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                _writer = new StreamWriter(stream) { AutoFlush = true };
                _currentLogDate = today;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка открытия файла лога: {ex.Message}");
            }
        }

        public void Log(string message)
        {
            string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string fullMessage = $"[{timestamp}] {message}";
            string today = DateTime.Now.ToString("yyyy-MM-dd");

            lock (_lock)
            {
                if (_disposed)
                    return;

                try
                {
                    if (_currentLogDate != today || _writer == null)
                        OpenLogFileForToday();

                    _writer?.WriteLine(fullMessage);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Ошибка записи лога: {ex.Message}");
                }
            }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed)
                    return;

                _disposed = true;
                try
                {
                    _writer?.Flush();
                    _writer?.Dispose();
                }
                finally
                {
                    _writer = null;
                }
            }
        }
    }
}
