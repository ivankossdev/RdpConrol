using System.Linq;

namespace RdpMonitorApp
{
    public enum RdpActionType
    {
        NetworkDisable,
        Shutdown
    }

    public class AppSettings
    {
        public RdpMonitorConfig RdpMonitor { get; set; } = new();
        public LoggingConfig Logging { get; set; } = new();

        /// <summary>
        /// Приводит настройки к согласованному виду (убирает null, пробелы, дубликаты).
        /// </summary>
        public void Normalize()
        {
            RdpMonitor ??= new RdpMonitorConfig();
            Logging ??= new LoggingConfig();

            RdpMonitor.WhiteList = (RdpMonitor.WhiteList ?? Array.Empty<string>())
                .Where(s => !string.IsNullOrWhiteSpace(s))
                .Select(s => s.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            RdpMonitor.ActionType = string.IsNullOrWhiteSpace(RdpMonitor.ActionType)
                ? nameof(RdpActionType.NetworkDisable)
                : RdpMonitor.ActionType.Trim();

            RdpMonitor.NetworkAdapterName = RdpMonitor.NetworkAdapterName?.Trim() ?? "";
            RdpMonitor.FailureLogonTypes ??= new[] { 3, 10 };
            RdpMonitor.SuccessLogonTypes ??= new[] { 2, 7, 10, 11 };

            Logging.LogDirectory = Logging.LogDirectory?.Trim() ?? "";
            Logging.FilePrefix = string.IsNullOrWhiteSpace(Logging.FilePrefix)
                ? "RdpMonitor"
                : Logging.FilePrefix.Trim();
        }

        /// <summary>
        /// Проверяет настройки и возвращает список ошибок (пустой список — всё корректно).
        /// </summary>
        public List<string> Validate()
        {
            var errors = new List<string>();

            if (!TryParseActionType(RdpMonitor.ActionType, out _))
            {
                errors.Add($"RdpMonitor.ActionType: недопустимое значение \"{RdpMonitor.ActionType}\". " +
                           $"Допустимо: {nameof(RdpActionType.NetworkDisable)} или {nameof(RdpActionType.Shutdown)}.");
            }

            if (RdpMonitor.FailThreshold < 1)
                errors.Add("RdpMonitor.FailThreshold должен быть больше 0.");

            if (RdpMonitor.WindowMinutes < 1)
                errors.Add("RdpMonitor.WindowMinutes должен быть больше 0.");

            if (RdpMonitor.ShutdownDelaySeconds < 0)
                errors.Add("RdpMonitor.ShutdownDelaySeconds не может быть отрицательным.");

            ValidateLogonTypes(errors, "RdpMonitor.FailureLogonTypes", RdpMonitor.FailureLogonTypes);
            ValidateLogonTypes(errors, "RdpMonitor.SuccessLogonTypes", RdpMonitor.SuccessLogonTypes);

            foreach (string entry in RdpMonitor.WhiteList)
            {
                if (!IpMatcher.IsValidPattern(entry))
                    errors.Add($"RdpMonitor.WhiteList: некорректная запись \"{entry}\" (ожидается IP, CIDR или LOCAL).");
            }

            return errors;
        }

        private static void ValidateLogonTypes(List<string> errors, string name, int[]? types)
        {
            if (types == null || types.Length == 0)
            {
                errors.Add($"{name} не должен быть пустым.");
                return;
            }

            if (types.Any(t => t < 0 || t > 20))
                errors.Add($"{name}: допустимы значения от 0 до 20.");
        }

        public static bool TryParseActionType(string? value, out RdpActionType actionType)
        {
            actionType = RdpActionType.NetworkDisable;
            if (string.IsNullOrWhiteSpace(value))
                return false;

            if (value.Trim().Equals(nameof(RdpActionType.NetworkDisable), StringComparison.OrdinalIgnoreCase))
            {
                actionType = RdpActionType.NetworkDisable;
                return true;
            }

            if (value.Trim().Equals(nameof(RdpActionType.Shutdown), StringComparison.OrdinalIgnoreCase))
            {
                actionType = RdpActionType.Shutdown;
                return true;
            }

            return false;
        }
    }

    public class RdpMonitorConfig
    {
        public string[] WhiteList { get; set; } = Array.Empty<string>();
        public int FailThreshold { get; set; } = 5;
        public int WindowMinutes { get; set; } = 5;
        public int ShutdownDelaySeconds { get; set; } = 10;
        public string ActionType { get; set; } = nameof(RdpActionType.NetworkDisable);
        public string NetworkAdapterName { get; set; } = "";

        /// <summary>
        /// Типы входа (LogonType), которые считаются неудачными попытками RDP.
        /// 3 — сетевой вход (NLA), 10 — RemoteInteractive.
        /// </summary>
        public int[] FailureLogonTypes { get; set; } = { 3, 10 };

        /// <summary>
        /// Типы успешного входа, которые логируются и восстанавливают сеть:
        /// 2 — интерактивный, 7 — разблокировка, 10 — RDP, 11 — кэшированный интерактивный.
        /// </summary>
        public int[] SuccessLogonTypes { get; set; } = { 2, 7, 10, 11 };
    }

    public class LoggingConfig
    {
        public bool Enabled { get; set; } = true;
        public string LogDirectory { get; set; } = ""; // если пусто – %ProgramData%\RdpConrol\Logs
        public string FilePrefix { get; set; } = "RdpMonitor";
    }
}
