using System.IO;
using System.Text;

namespace RdpMonitorApp
{
    /// <summary>
    /// Захватывает вывод службы (Console.Out/Console.Error) в кольцевой буфер,
    /// который панель управления читает через IPC.
    /// </summary>
    internal sealed class ServiceLogBuffer : TextWriter
    {
        private const int MaxEntries = 2_000;
        private const int MaxPendingChars = 8_000;

        private readonly object _lock = new();
        private readonly LinkedList<LogLine> _lines = new();
        private readonly StringBuilder _pending = new();
        private long _lastSequence;

        public override Encoding Encoding => Encoding.UTF8;

        public override void Write(char value)
        {
            lock (_lock)
            {
                Append(value.ToString());
            }
        }

        public override void Write(string? value)
        {
            if (string.IsNullOrEmpty(value))
                return;

            lock (_lock)
            {
                Append(value);
            }
        }

        public override void WriteLine(string? value)
        {
            lock (_lock)
            {
                Append(value ?? string.Empty);
                Append(Environment.NewLine);
            }
        }

        public override void WriteLine()
        {
            lock (_lock)
            {
                Append(Environment.NewLine);
            }
        }

        public void AddLine(string message)
        {
            lock (_lock)
            {
                AddMessageLines(message);
            }
        }

        public (LogLine[] Entries, long LastSequence) GetSince(long afterSequence, int maxEntries = MaxEntries)
        {
            if (maxEntries < 1)
                maxEntries = 1;

            lock (_lock)
            {
                var entries = new List<LogLine>();
                foreach (LogLine line in _lines)
                {
                    if (line.Sequence <= afterSequence)
                        continue;

                    entries.Add(line);
                    if (entries.Count >= maxEntries)
                        break;
                }

                long last = entries.Count > 0 ? entries[^1].Sequence : afterSequence;
                return (entries.ToArray(), last);
            }
        }

        private void Append(string text)
        {
            foreach (char ch in text)
            {
                if (ch == '\n')
                {
                    AddLineLocked(_pending.ToString().TrimEnd('\r'));
                    _pending.Clear();
                }
                else
                {
                    _pending.Append(ch);
                    if (_pending.Length >= MaxPendingChars)
                    {
                        AddLineLocked(_pending.ToString());
                        _pending.Clear();
                    }
                }
            }
        }

        private void AddMessageLines(string message)
        {
            string normalized = message.Replace("\r\n", "\n").Replace('\r', '\n');
            foreach (string part in normalized.Split('\n'))
                AddLineLocked(part);
        }

        private void AddLineLocked(string message)
        {
            var line = new LogLine
            {
                Sequence = ++_lastSequence,
                Timestamp = DateTime.Now,
                Message = message
            };
            _lines.AddLast(line);
            while (_lines.Count > MaxEntries)
                _lines.RemoveFirst();
        }
    }

    /// <summary>
    /// Очередь уведомлений (для всплывающих подсказок панели управления).
    /// </summary>
    internal sealed class NotificationBuffer
    {
        private const int MaxEntries = 200;

        private readonly object _lock = new();
        private readonly LinkedList<AlertLine> _alerts = new();
        private long _lastSequence;

        public void Add(string message)
        {
            lock (_lock)
            {
                _alerts.AddLast(new AlertLine
                {
                    Sequence = ++_lastSequence,
                    Timestamp = DateTime.Now,
                    Message = message
                });

                while (_alerts.Count > MaxEntries)
                    _alerts.RemoveFirst();
            }
        }

        public (AlertLine[] Entries, long LastSequence) GetSince(long afterSequence, int maxEntries = MaxEntries)
        {
            if (maxEntries < 1)
                maxEntries = 1;

            lock (_lock)
            {
                var entries = new List<AlertLine>();
                foreach (AlertLine alert in _alerts)
                {
                    if (alert.Sequence <= afterSequence)
                        continue;

                    entries.Add(alert);
                    if (entries.Count >= maxEntries)
                        break;
                }

                long last = entries.Count > 0 ? entries[^1].Sequence : afterSequence;
                return (entries.ToArray(), last);
            }
        }
    }
}
