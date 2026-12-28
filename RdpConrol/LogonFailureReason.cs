using System.Globalization;

namespace RdpMonitorApp
{
    /// <summary>
    /// Преобразует поля Status/SubStatus события 4625 в понятную причину отказа.
    /// </summary>
    public static class LogonFailureReason
    {
        public static string Describe(string? status, string? subStatus)
        {
            string? code = FirstNonZero(subStatus) ?? FirstNonZero(status);
            if (code == null)
                return "Причина не указана";

            string? text = code.ToUpperInvariant() switch
            {
                "0XC000006A" => "Неверный пароль",
                "0XC0000064" => "Пользователь не существует",
                "0XC000006D" => "Неверное имя пользователя или пароль",
                "0XC0000234" => "Учётная запись заблокирована",
                "0XC0000072" => "Учётная запись отключена",
                "0XC0000071" => "Срок действия пароля истёк",
                "0XC0000193" => "Срок действия учётной записи истёк",
                "0XC000006F" => "Вход запрещён в указанное время",
                "0XC0000070" => "Вход запрещён с этой рабочей станции",
                "0XC000006E" => "Ограничение учётной записи",
                "0XC0000224" => "Требуется смена пароля",
                _ => null
            };

            return text == null ? $"Неизвестная причина ({code})" : $"{text} ({code})";
        }

        private static string? FirstNonZero(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return null;

            string trimmed = value.Trim();
            if (trimmed == "-")
                return null;

            if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                string digits = trimmed[2..].Trim();
                if (digits.Length == 0)
                    return null;

                if (!ulong.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong hex))
                    return null;

                if (hex == 0)
                    return null;

                return hex <= uint.MaxValue
                    ? "0x" + ((uint)hex).ToString("X8", CultureInfo.InvariantCulture)
                    : "0x" + hex.ToString("X", CultureInfo.InvariantCulture);
            }

            if (uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint number))
                return number == 0 ? null : "0x" + number.ToString("X8", CultureInfo.InvariantCulture);

            return null;
        }
    }
}
