using System;
using System.IO;
using System.Text;

namespace RdpMonitorApp
{
    /// <summary>
    /// Возникает, когда другой экземпляр RdpMonitor уже является писателем
    /// журнала с тем же каталогом и префиксом.
    /// </summary>
    public sealed class LogWriterAlreadyOwnedException : IOException
    {
        public LogWriterAlreadyOwnedException(
            string lockFilePath,
            string? ownerDescription,
            IOException innerException)
            : base(BuildMessage(lockFilePath, ownerDescription), innerException)
        {
            LockFilePath = lockFilePath;
            OwnerDescription = ownerDescription;
        }

        public string LockFilePath { get; }

        public string? OwnerDescription { get; }

        private static string BuildMessage(string lockFilePath, string? ownerDescription)
        {
            string owner = string.IsNullOrWhiteSpace(ownerDescription)
                ? "владелец не сообщил данные"
                : ownerDescription!.Trim();

            return $"Файловый журнал {lockFilePath} уже занят другим экземпляром RdpMonitor ({owner}). " +
                   "Повторная запись остановлена, чтобы не повредить журнал.";
        }
    }

    /// <summary>
    /// Потокобезопасный логгер для записи событий в файл с ротацией по дням.
    /// Ошибки файловой системы не должны ронять мониторинг: они выводятся в консоль.
    /// Исключение — занятый другим экземпляром журнал: второй писатель не допускается.
    /// </summary>
    public class EventLogger : IDisposable
    {
        private const int ErrorSharingViolation = 32;
        private const int ErrorLockViolation = 33;

        private readonly string _logDirectory;
        private readonly string _filePrefix;
        private readonly string _leaseFilePath;
        private readonly object _lock = new();
        private StreamWriter? _writer;
        private FileStream? _writerLease;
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
            _leaseFilePath = Path.Combine(_logDirectory, $"{_filePrefix}.writer.lock");

            try
            {
                Directory.CreateDirectory(_logDirectory);
                lock (_lock)
                {
                    AcquireWriterLease();
                    OpenLogFileForToday();
                }
            }
            catch (LogWriterAlreadyOwnedException)
            {
                lock (_lock)
                    ReleaseWriterLease();
                throw;
            }
            catch (Exception ex)
            {
                lock (_lock)
                    ReleaseWriterLease();
                Console.WriteLine($"Файловое логирование недоступно ({_logDirectory}): {ex.Message}");
            }
        }

        /// <summary>
        /// Занимает отдельный lock-файл на всё время жизни логгера. Блокировка
        /// файловая, а не потоковая: она действует и между разными процессами.
        /// После аварийного завершения процесса ОС снимает её автоматически.
        /// </summary>
        private void AcquireWriterLease()
        {
            FileStream lease;
            try
            {
                lease = new FileStream(
                    _leaseFilePath,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.Read,
                    256,
                    FileOptions.WriteThrough);
            }
            catch (IOException ex) when (IsSharingViolation(ex))
            {
                string? owner = TryReadLeaseOwner();
                throw new LogWriterAlreadyOwnedException(_leaseFilePath, owner, ex);
            }

            try
            {
                string owner = $"PID {Environment.ProcessId}, запущен {DateTime.Now:yyyy-MM-dd HH:mm:ss}";
                byte[] payload = Encoding.UTF8.GetBytes(owner + Environment.NewLine);
                lease.SetLength(0);
                lease.Write(payload, 0, payload.Length);
                lease.Flush(flushToDisk: true);
                _writerLease = lease;
            }
            catch
            {
                lease.Dispose();
                throw;
            }
        }

        private string? TryReadLeaseOwner()
        {
            try
            {
                using var stream = new FileStream(
                    _leaseFilePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                char[] buffer = new char[256];
                int read = reader.Read(buffer, 0, buffer.Length);
                string owner = new string(buffer, 0, read).Trim();
                return owner.Length == 0 ? null : owner;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static bool IsSharingViolation(IOException exception)
        {
            int code = exception.HResult & 0xFFFF;
            return code == ErrorSharingViolation || code == ErrorLockViolation;
        }

        private void ReleaseWriterLease()
        {
            if (_writerLease == null)
                return;

            _writerLease.Dispose();
            _writerLease = null;

            try
            {
                File.Delete(_leaseFilePath);
            }
            catch (IOException)
            {
                // Следующий писатель уже успел открыть lock-файл — он сам удалит его при выходе.
            }
            catch (UnauthorizedAccessException)
            {
                // Удаление необязательно: файловая блокировка уже снята закрытием handle.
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
                    ReleaseWriterLease();
                }
            }
        }
    }
}
