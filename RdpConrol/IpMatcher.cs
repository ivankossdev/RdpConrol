using System.Net;

namespace RdpMonitorApp
{
    /// <summary>
    /// Нормализация IP-адресов и проверка их вхождения в белый список
    /// (точное совпадение, CIDR-диапазон или специальное значение LOCAL).
    /// </summary>
    public static class IpMatcher
    {
        public const string Local = "LOCAL";

        /// <summary>
        /// Приводит адрес к каноническому виду: IPv4-mapped IPv6 → IPv4,
        /// loopback и пустые значения → LOCAL.
        /// </summary>
        public static string Normalize(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return Local;

            string trimmed = value.Trim();
            if (trimmed.Equals(Local, StringComparison.OrdinalIgnoreCase))
                return Local;

            if (!IPAddress.TryParse(trimmed, out var address))
                return Local;

            address = ToCanonical(address);
            return IPAddress.IsLoopback(address) ? Local : address.ToString();
        }

        public static bool IsValidPattern(string? pattern)
        {
            if (string.IsNullOrWhiteSpace(pattern))
                return false;

            if (pattern.Trim().Equals(Local, StringComparison.OrdinalIgnoreCase))
                return true;

            return TryParsePattern(pattern, out _, out _);
        }

        public static bool IsMatch(string? address, string? pattern)
        {
            if (string.IsNullOrWhiteSpace(address) || string.IsNullOrWhiteSpace(pattern))
                return false;

            address = address.Trim();
            pattern = pattern.Trim();

            if (pattern.Equals(Local, StringComparison.OrdinalIgnoreCase))
                return address.Equals(Local, StringComparison.OrdinalIgnoreCase);

            if (!IPAddress.TryParse(address, out var parsedAddress))
                return false;

            if (!TryParsePattern(pattern, out var network, out int prefixLength))
                return false;

            parsedAddress = ToCanonical(parsedAddress);
            if (parsedAddress.AddressFamily != network.AddressFamily)
                return false;

            byte[] addressBytes = parsedAddress.GetAddressBytes();
            byte[] networkBytes = network.GetAddressBytes();

            int fullBytes = prefixLength / 8;
            for (int i = 0; i < fullBytes; i++)
            {
                if (addressBytes[i] != networkBytes[i])
                    return false;
            }

            int remainingBits = prefixLength % 8;
            if (remainingBits > 0)
            {
                int mask = 0xFF << (8 - remainingBits);
                if ((addressBytes[fullBytes] & mask) != (networkBytes[fullBytes] & mask))
                    return false;
            }

            return true;
        }

        private static bool TryParsePattern(string pattern, out IPAddress network, out int prefixLength)
        {
            network = IPAddress.None;
            prefixLength = 0;

            string[] parts = pattern.Split('/');
            if (parts.Length > 2 || parts[0].Length == 0)
                return false;

            if (!IPAddress.TryParse(parts[0], out var parsed))
                return false;

            parsed = ToCanonical(parsed);
            int maxPrefix = parsed.GetAddressBytes().Length * 8;

            if (parts.Length == 2)
            {
                if (!int.TryParse(parts[1], out prefixLength) || prefixLength < 0 || prefixLength > maxPrefix)
                    return false;
            }
            else
            {
                prefixLength = maxPrefix;
            }

            network = parsed;
            return true;
        }

        private static IPAddress ToCanonical(IPAddress address)
            => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }
}
