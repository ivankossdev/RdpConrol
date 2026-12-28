using System;

namespace RdpMonitorApp
{
    public sealed class UserFailureStat
    {
        public string User { get; init; } = "";
        public string Ip { get; init; } = "";
        public int Count { get; init; }
        public DateTime LastAttempt { get; init; }
        public string Reason { get; init; } = "";
    }

    public class FailCounter
    {
        /// <summary>Максимум IP-адресов, для которых одновременно хранятся счётчики.</summary>
        public const int MaxTrackedIps = 10_000;

        /// <summary>Максимум пар «логин — IP» в статистике.</summary>
        public const int MaxTrackedUserEntries = 20_000;

        /// <summary>Максимум отметок времени, хранимых для одной пары «логин — IP».</summary>
        public const int MaxSamplesPerUserEntry = 2_000;

        private static readonly TimeSpan PruneInterval = TimeSpan.FromSeconds(30);

        private readonly object _lock = new();
        private readonly Dictionary<string, List<DateTime>> _attempts = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<DateTime>> _failureHistory = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, UserAttemptEntry> _userAttempts = new(StringComparer.OrdinalIgnoreCase);
        private readonly int _threshold;
        private readonly TimeSpan _window;
        private readonly TimeSpan _successAlertWindow;
        private readonly string[] _whiteList;
        private DateTime _lastGlobalPrune = DateTime.UtcNow;

        public FailCounter(
            int threshold,
            int windowMinutes,
            IEnumerable<string>? whiteList,
            int successAlertWindowMinutes = 60)
        {
            if (threshold < 1)
                throw new ArgumentOutOfRangeException(nameof(threshold), "Порог должен быть больше 0.");
            if (windowMinutes < 1)
                throw new ArgumentOutOfRangeException(nameof(windowMinutes), "Окно должно быть больше 0 минут.");
            if (successAlertWindowMinutes < 1)
                throw new ArgumentOutOfRangeException(nameof(successAlertWindowMinutes), "Окно оповещения должно быть больше 0 минут.");

            _threshold = threshold;
            _window = TimeSpan.FromMinutes(windowMinutes);
            _successAlertWindow = TimeSpan.FromMinutes(successAlertWindowMinutes);
            _whiteList = (whiteList ?? Enumerable.Empty<string>())
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Select(s => s.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        public int Threshold => _threshold;

        /// <summary>
        /// Регистрирует неудачную попытку. Возвращает true, если достигнут порог.
        /// Очистка счётчика и выполнение защитного действия — обязанность вызывающего кода,
        /// чтобы не удерживать внутреннюю блокировку во время долгих операций.
        /// </summary>
        public bool RegisterFail(string ip) => RegisterFail(ip, "-", "-");

        public bool RegisterFail(string ip, string user, string reason)
        {
            if (IsWhiteListed(ip))
                return false;

            user = string.IsNullOrWhiteSpace(user) ? "-" : user.Trim();
            reason = string.IsNullOrWhiteSpace(reason) ? "-" : reason.Trim();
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

                // Отдельная история не очищается при срабатывании порога: она нужна,
                // чтобы заметить успешный вход после серии неудач.
                if (!_failureHistory.TryGetValue(ip, out var history))
                {
                    history = new List<DateTime>();
                    _failureHistory[ip] = history;
                }

                history.Add(now);
                history.RemoveAll(t => now - t > _successAlertWindow);
                // Для оповещения достаточно знать, что порог набран: храним не больше порога
                // последних отметок, иначе один IP может занять память миллионами записей.
                if (history.Count > _threshold)
                    history.RemoveRange(0, history.Count - _threshold);

                string userKey = BuildUserKey(ip, user);
                if (!_userAttempts.TryGetValue(userKey, out var userEntry))
                {
                    userEntry = new UserAttemptEntry { Ip = ip };
                    _userAttempts[userKey] = userEntry;
                }

                userEntry.User = user;
                userEntry.Reason = reason;
                userEntry.Attempts.Add(now);
                userEntry.Attempts.RemoveAll(t => now - t > _window);
                if (userEntry.Attempts.Count > MaxSamplesPerUserEntry)
                    userEntry.Attempts.RemoveRange(0, userEntry.Attempts.Count - MaxSamplesPerUserEntry);

                PruneStaleEntries(now);
                EnforceCapacityLimits();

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
                _failureHistory.Remove(ip);

                foreach (string key in _userAttempts.Keys.ToList())
                {
                    if (_userAttempts[key].Ip.Equals(ip, StringComparison.OrdinalIgnoreCase))
                        _userAttempts.Remove(key);
                }
            }
        }

        /// <summary>
        /// Количество неудачных попыток с IP за окно оповещения (включая попытки,
        /// после которых счётчик порога уже был очищен).
        /// </summary>
        public int GetRecentFailureCount(string ip)
        {
            var now = DateTime.UtcNow;
            lock (_lock)
            {
                if (!_failureHistory.TryGetValue(ip, out var history))
                    return 0;

                return history.Count(t => now - t <= _successAlertWindow);
            }
        }

        /// <summary>
        /// Возвращает копию данных для статистики по IP: кол-во попыток в текущем окне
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

        /// <summary>
        /// Статистика неудачных попыток по паре «логин — IP» в текущем окне.
        /// </summary>
        public IReadOnlyList<UserFailureStat> GetUserStatistics()
        {
            var now = DateTime.UtcNow;
            lock (_lock)
            {
                var result = new List<UserFailureStat>();
                foreach (var entry in _userAttempts.Values)
                {
                    var recent = entry.Attempts.Where(t => now - t <= _window).ToList();
                    if (recent.Count == 0)
                        continue;

                    result.Add(new UserFailureStat
                    {
                        User = entry.User,
                        Ip = entry.Ip,
                        Count = recent.Count,
                        LastAttempt = recent.Max().ToLocalTime(),
                        Reason = entry.Reason
                    });
                }

                return result
                    .OrderByDescending(s => s.Count)
                    .ThenByDescending(s => s.LastAttempt)
                    .ThenBy(s => s.User, StringComparer.OrdinalIgnoreCase)
                    .ToList();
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

        private static string BuildUserKey(string ip, string user)
            => ip.ToLowerInvariant() + "\u001F" + user.ToLowerInvariant();

        private void PruneStaleEntries(DateTime now)
        {
            // Полную чистку делаем не чаще раза в PruneInterval, чтобы поток событий
            // не заставлял перебирать все словари на каждой попытке входа.
            if (now - _lastGlobalPrune < PruneInterval)
                return;

            foreach (string key in _attempts.Keys.ToList())
            {
                var list = _attempts[key];
                list.RemoveAll(t => now - t > _window);
                if (list.Count == 0)
                    _attempts.Remove(key);
            }

            foreach (string key in _failureHistory.Keys.ToList())
            {
                var list = _failureHistory[key];
                list.RemoveAll(t => now - t > _successAlertWindow);
                if (list.Count == 0)
                    _failureHistory.Remove(key);
            }

            foreach (string key in _userAttempts.Keys.ToList())
            {
                var entry = _userAttempts[key];
                entry.Attempts.RemoveAll(t => now - t > _window);
                if (entry.Attempts.Count == 0)
                    _userAttempts.Remove(key);
            }

            _lastGlobalPrune = now;
        }

        private void EnforceCapacityLimits()
        {
            TrimOldest(_attempts, static list => list.Count > 0 ? list[^1] : DateTime.MinValue,
                MaxTrackedIps, MaxTrackedIps / 10);
            TrimOldest(_failureHistory, static list => list.Count > 0 ? list[^1] : DateTime.MinValue,
                MaxTrackedIps, MaxTrackedIps / 10);
            TrimOldest(_userAttempts, static entry => entry.Attempts.Count > 0 ? entry.Attempts[^1] : DateTime.MinValue,
                MaxTrackedUserEntries, MaxTrackedUserEntries / 10);
        }

        private static void TrimOldest<T>(
            Dictionary<string, T> entries,
            Func<T, DateTime> lastUsed,
            int maxCount,
            int batch)
        {
            if (entries.Count <= maxCount)
                return;

            int removeCount = entries.Count - maxCount + batch;
            var keysToRemove = entries
                .OrderBy(kvp => lastUsed(kvp.Value))
                .Take(removeCount)
                .Select(kvp => kvp.Key)
                .ToList();

            foreach (string key in keysToRemove)
                entries.Remove(key);
        }

        private sealed class UserAttemptEntry
        {
            public string Ip { get; set; } = "";
            public string User { get; set; } = "";
            public string Reason { get; set; } = "";
            public List<DateTime> Attempts { get; } = new();
        }
    }
}
