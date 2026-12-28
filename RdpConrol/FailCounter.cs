using System;

namespace RdpMonitorApp
{
    public class FailCounter
    {
        private readonly object _lock = new();
        private readonly Dictionary<string, List<DateTime>> _attempts = new(StringComparer.OrdinalIgnoreCase);
        private readonly int _threshold;
        private readonly TimeSpan _window;
        private readonly string[] _whiteList;
        private DateTime _lastGlobalPrune = DateTime.UtcNow;

        public FailCounter(int threshold, int windowMinutes, IEnumerable<string>? whiteList)
        {
            if (threshold < 1)
                throw new ArgumentOutOfRangeException(nameof(threshold), "Порог должен быть больше 0.");
            if (windowMinutes < 1)
                throw new ArgumentOutOfRangeException(nameof(windowMinutes), "Окно должно быть больше 0 минут.");

            _threshold = threshold;
            _window = TimeSpan.FromMinutes(windowMinutes);
            _whiteList = (whiteList ?? Enumerable.Empty<string>())
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Select(s => s.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        /// <summary>
        /// Регистрирует неудачную попытку. Возвращает true, если достигнут порог.
        /// Очистка счётчика и выполнение защитного действия — обязанность вызывающего кода,
        /// чтобы не удерживать внутреннюю блокировку во время долгих операций.
        /// </summary>
        public bool RegisterFail(string ip)
        {
            if (IsWhiteListed(ip))
                return false;

            var now = DateTime.UtcNow;
            lock (_lock)
            {
                if (!_attempts.TryGetValue(ip, out var list))
                {
                    list = new List<DateTime>();
                    _attempts[ip] = list;
                }

                list.Add(now);
                list.RemoveAll(t => now - t > _window);

                PruneStaleEntries(now);

                if (list.Count >= _threshold)
                {
                    _attempts.Remove(ip);
                    return true;
                }

                return false;
            }
        }

        public void ResetForIp(string ip)
        {
            lock (_lock)
            {
                _attempts.Remove(ip);
            }
        }

        /// <summary>
        /// Возвращает копию данных для статистики: IP, кол-во попыток в текущем окне
        /// и время последней попытки (локальное).
        /// </summary>
        public Dictionary<string, (int Count, DateTime LastAttempt)> GetStatistics()
        {
            var now = DateTime.UtcNow;
            lock (_lock)
            {
                var result = new Dictionary<string, (int, DateTime)>(StringComparer.OrdinalIgnoreCase);
                foreach (var kvp in _attempts)
                {
                    var recent = kvp.Value.Where(t => now - t <= _window).ToList();
                    if (recent.Count == 0)
                        continue;

                    result[kvp.Key] = (recent.Count, recent.Max().ToLocalTime());
                }

                return result;
            }
        }

        public bool IsWhiteListed(string ip)
        {
            foreach (string pattern in _whiteList)
            {
                if (IpMatcher.IsMatch(ip, pattern))
                    return true;
            }

            return false;
        }

        private void PruneStaleEntries(DateTime now)
        {
            // Убираем записи по «давно молчащим» IP, чтобы словарь не рос бесконечно.
            if (_attempts.Count <= 1000 && now - _lastGlobalPrune <= _window)
                return;

            foreach (string key in _attempts.Keys.ToList())
            {
                var list = _attempts[key];
                list.RemoveAll(t => now - t > _window);
                if (list.Count == 0)
                    _attempts.Remove(key);
            }

            _lastGlobalPrune = now;
        }
    }
}
