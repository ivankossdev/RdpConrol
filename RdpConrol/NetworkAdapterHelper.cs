using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;

namespace RdpMonitorApp
{
    public sealed class NetworkAdapterInfo
    {
        public string Name { get; init; } = "";
        public string Description { get; init; } = "";
        public string Status { get; init; } = "";
        public string LinkSpeed { get; init; } = "";
        public string Ipv4Addresses { get; init; } = "";
    }

    public static class NetworkAdapterHelper
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true
        };

        /// <summary>
        /// Возвращает список реальных сетевых адаптеров через Get-NetAdapter.
        /// Именно эти имена ожидает Disable-NetAdapter/Enable-NetAdapter.
        /// </summary>
        public static IReadOnlyList<NetworkAdapterInfo> GetAdapters()
        {
            const string script = """
                $ErrorActionPreference = 'Stop'
                $result = @(Get-NetAdapter | Sort-Object Name | ForEach-Object {
                    $ips = @(Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Select-Object -ExpandProperty IPAddress)
                    [pscustomobject]@{
                        Name = $_.Name
                        Status = [string]$_.Status
                        Description = [string]$_.InterfaceDescription
                        LinkSpeed = [string]$_.LinkSpeed
                        Ipv4 = ($ips -join ', ')
                    }
                })
                ConvertTo-Json -InputObject $result -Compress -Depth 3
                """;

            if (!PowerShellRunner.TryRun(script, null, out string stdout, out string stderr, 10_000))
                throw new InvalidOperationException($"Не удалось получить список адаптеров: {stderr}");

            if (string.IsNullOrWhiteSpace(stdout))
                return Array.Empty<NetworkAdapterInfo>();

            try
            {
                var items = JsonSerializer.Deserialize<List<AdapterDto>>(stdout, JsonOptions)
                            ?? new List<AdapterDto>();

                return items
                    .Where(a => !string.IsNullOrWhiteSpace(a.Name))
                    .Where(a => !string.Equals(a.Status, "Not Present", StringComparison.OrdinalIgnoreCase))
                    .Select(a => new NetworkAdapterInfo
                    {
                        Name = a.Name!.Trim(),
                        Description = a.Description ?? "",
                        Status = TranslateStatus(a.Status),
                        LinkSpeed = string.IsNullOrWhiteSpace(a.LinkSpeed) ? "—" : a.LinkSpeed!,
                        Ipv4Addresses = string.IsNullOrWhiteSpace(a.Ipv4) ? "—" : a.Ipv4!
                    })
                    .ToList();
            }
            catch (JsonException ex)
            {
                throw new InvalidOperationException($"Некорректный ответ PowerShell: {ex.Message}", ex);
            }
        }

        private static string TranslateStatus(string? status)
        {
            if (string.IsNullOrWhiteSpace(status))
                return "—";

            return status.Trim() switch
            {
                "Up" => "Подключён (Up)",
                "Disconnected" => "Нет подключения (Disconnected)",
                "Disabled" => "Отключён (Disabled)",
                "Not Present" => "Отсутствует (Not Present)",
                "Dormant" => "Ожидает (Dormant)",
                "Lower Layer Down" => "Нет связи (Lower Layer Down)",
                "Test" => "Проверка (Test)",
                "Unknown" => "Неизвестно (Unknown)",
                _ => status.Trim()
            };
        }

        /// <summary>
        /// Возвращает первый IPv4-адрес адаптера по его имени (регистронезависимо).
        /// Возвращает null, если адаптер не найден или не имеет IPv4-адресов.
        /// </summary>
        public static string? GetAdapterIpAddress(string? adapterName)
        {
            if (string.IsNullOrWhiteSpace(adapterName))
                return null;

            var adapters = NetworkInterface.GetAllNetworkInterfaces();
            var adapter = adapters.FirstOrDefault(a => a.Name.Equals(adapterName, StringComparison.OrdinalIgnoreCase));
            if (adapter == null)
                return null;

            var ipProperties = adapter.GetIPProperties();
            var ipv4Address = ipProperties.UnicastAddresses
                .FirstOrDefault(addr => addr.Address.AddressFamily == AddressFamily.InterNetwork);

            return ipv4Address?.Address.ToString();
        }

        private sealed class AdapterDto
        {
            public string? Name { get; set; }
            public string? Status { get; set; }
            public string? Description { get; set; }
            public string? LinkSpeed { get; set; }
            public string? Ipv4 { get; set; }
        }
    }
}
