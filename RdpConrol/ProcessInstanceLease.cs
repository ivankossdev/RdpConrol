using System.Threading;

namespace RdpMonitorApp
{
    /// <summary>
    /// Именованный межпроцессный семафор на одного владельца. Нужен для объектов,
    /// которые должны существовать только в одном процессе на машину: например,
    /// для самой службы мониторинга. В отличие от Mutex не реентерабелен:
    /// повторный захват тем же потоком тоже отклоняется.
    /// </summary>
    internal sealed class ProcessInstanceLease : IDisposable
    {
        private Semaphore? _semaphore;

        public ProcessInstanceLease(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                throw new ArgumentException("Имя межпроцессного объекта не задано.", nameof(name));

            _semaphore = new Semaphore(1, 1, name);
            IsAcquired = _semaphore.WaitOne(0);
        }

        public bool IsAcquired { get; private set; }

        public void Dispose()
        {
            Semaphore? semaphore = _semaphore;
            _semaphore = null;
            if (semaphore == null)
                return;

            try
            {
                if (IsAcquired)
                    semaphore.Release();
            }
            catch (SemaphoreFullException)
            {
                // Объект уже не принадлежит этому экземпляру.
            }
            finally
            {
                IsAcquired = false;
                semaphore.Dispose();
            }
        }
    }
}
