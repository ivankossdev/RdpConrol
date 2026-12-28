using System.IO;
using System.Text;

namespace RdpMonitorApp
{
    /// <summary>
    /// Перенаправляет Console.Out/Console.Error в буфер, который забирает окно.
    /// Потокобезопасен и не блокирует поток обработки событий на обновлении UI.
    /// </summary>
    internal sealed class UiTextWriter : TextWriter
    {
        private const int MaxBufferChars = 2_000_000;
        private readonly object _lock = new();
        private readonly StringBuilder _buffer = new();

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
                Append(NewLine);
            }
        }

        public override void WriteLine()
        {
            lock (_lock)
            {
                Append(NewLine);
            }
        }

        public string Drain()
        {
            lock (_lock)
            {
                if (_buffer.Length == 0)
                    return string.Empty;

                string text = _buffer.ToString();
                _buffer.Clear();
                return text;
            }
        }

        private void Append(string value)
        {
            if (_buffer.Length + value.Length > MaxBufferChars)
                _buffer.Remove(0, _buffer.Length / 2);
            _buffer.Append(value);
        }
    }
}
