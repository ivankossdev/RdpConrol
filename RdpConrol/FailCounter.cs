using System;
using System.Collections.Generic;
using System.Linq;

namespace RdpMonitorApp
{
    public class FailCounter
    {
        private readonly object _lock = new();
        private readonly Dictionary<string, List<DateTime>> _attempts = new(StringComparer.OrdinalIgnoreCase);
        private readonly int _threshold;
        private readonly TimeSpan _window;
        private readonly HashSet<string> _whiteList;

        public event Action<string>? OnThresholdReached;

        public FailCounter(int threshold, int windowMinutes, IEnumerable<string> whiteList)
        {
            _threshold = threshold;
            _window = TimeSpan.FromMinutes(windowMinutes);
            _whiteList = new HashSet<string>(whiteList, StringComparer.OrdinalIgnoreCase);
        }

        public bool RegisterFail(string ip)
        {
            if (_whiteList.Contains(ip))
                return false;

            lock (_lock)
            {
                if (!_attempts.TryGetValue(ip, out var list))
                {
                    list = new List<DateTime>();
                    _attempts[ip] = list;
                }

                list.Add(DateTime.UtcNow);
                list.RemoveAll(t => DateTime.UtcNow - t > _window);

                if (list.Count >= _threshold)
                {
                    OnThresholdReached?.Invoke(ip);
                    list.Clear();
                    return true;
                }
                return false;
            }
        }

        public void ResetForIp(string ip)
        {
            lock (_lock)
            {
                if (_attempts.ContainsKey(ip))
                    _attempts.Remove(ip);
            }
        }

        // Возвращает копию данных для статистики: IP, кол-во попыток, время последней попытки (локальное)
        public Dictionary<string, (int Count, DateTime LastAttempt)> GetStatistics()
        {
            lock (_lock)
            {
                var result = new Dictionary<string, (int, DateTime)>(StringComparer.OrdinalIgnoreCase);
                foreach (var kvp in _attempts)
                {
                    if (kvp.Value.Count > 0)
                    {
                        var last = kvp.Value.OrderByDescending(t => t).FirstOrDefault();
                        result[kvp.Key] = (kvp.Value.Count, last.ToLocalTime());
                    }
                }
                return result;
            }
        }

        // Проверка, есть ли IP в белом списке
        public bool IsWhiteListed(string ip) => _whiteList.Contains(ip);
    }
}