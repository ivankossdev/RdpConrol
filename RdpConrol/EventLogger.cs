using System;
using System.IO;
using System.Threading;

namespace RdpMonitorApp
{
    /// <summary>
    /// Простой потокобезопасный логгер для записи событий в файл с ротацией по дням.
    /// </summary>
    public class EventLogger : IDisposable
    {
        private readonly string _logDirectory;
        private readonly string _filePrefix;
        private readonly object _lock = new object();
        private StreamWriter _writer;
        private string _currentLogDate; // в формате "yyyy-MM-dd"

        public EventLogger(string logDirectory = null, string filePrefix = "RdpMonitor")
        {
            _logDirectory = logDirectory ?? Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Logs");
            _filePrefix = filePrefix;
            Directory.CreateDirectory(_logDirectory);
            OpenLogFileForToday();
        }

        private void OpenLogFileForToday()
        {
            string today = DateTime.Now.ToString("yyyy-MM-dd");
            if (_currentLogDate == today && _writer != null)
                return;

            lock (_lock)
            {
                // Закрываем старый writer, если есть
                _writer?.Flush();
                _writer?.Dispose();

                string logFilePath = Path.Combine(_logDirectory, $"{_filePrefix}_{today}.log");
                _writer = new StreamWriter(logFilePath, append: true);
                _currentLogDate = today;
            }
        }

        public void Log(string message)
        {
            // Проверяем, не наступил ли новый день
            string today = DateTime.Now.ToString("yyyy-MM-dd");
            if (_currentLogDate != today)
                OpenLogFileForToday();

            string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string fullMessage = $"[{timestamp}] {message}";

            lock (_lock)
            {
                try
                {
                    _writer.WriteLine(fullMessage);
                    _writer.Flush(); // сразу пишем на диск, чтобы не потерять при сбое
                }
                catch (Exception ex)
                {
                    // Если запись не удалась, выводим ошибку в консоль (или можно игнорировать)
                    Console.WriteLine($"Ошибка записи лога: {ex.Message}");
                }
            }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                _writer?.Flush();
                _writer?.Dispose();
                _writer = null;
            }
        }
    }
}