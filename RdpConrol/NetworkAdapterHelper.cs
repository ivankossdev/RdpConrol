using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;

namespace RdpMonitorApp
{
    public static class NetworkAdapterHelper
    {
        /// <summary>
        /// Выводит в консоль таблицу со всеми сетевыми адаптерами (имя, статус, тип, скорость, IP)
        /// </summary>
        public static void PrintNetworkAdapters()
        {
            var adapters = NetworkInterface.GetAllNetworkInterfaces();
            Console.WriteLine("\nСписок сетевых адаптеров:");
            Console.WriteLine(new string('-', 80));
            Console.WriteLine($"{"Имя",-25} {"Статус",-10} {"Тип",-15} {"Скорость (Mbps)",-15} {"IPv4-адреса"}");
            Console.WriteLine(new string('-', 80));

            foreach (var adapter in adapters)
            {
                // Получаем IPv4-адреса
                var ipProperties = adapter.GetIPProperties();
                var ipv4Addresses = ipProperties.UnicastAddresses
                    .Where(addr => addr.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    .Select(addr => addr.Address.ToString())
                    .ToList();

                string ipList = ipv4Addresses.Count > 0 ? string.Join(", ", ipv4Addresses) : "—";

                // Пропускаем loopback для краткости, но можно оставить
                // if (adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                Console.WriteLine($"{adapter.Name,-25} {adapter.OperationalStatus,-10} {adapter.NetworkInterfaceType,-15} {adapter.Speed / 1_000_000,-15} {ipList}");
            }
            Console.WriteLine(new string('-', 80));
            Console.WriteLine($"Всего адаптеров: {adapters.Length}\n");
        }

        /// <summary>
        /// Возвращает список имён адаптеров (по умолчанию только активные)
        /// </summary>
        public static List<string> GetAdapterNames(bool onlyActive = true)
        {
            var adapters = NetworkInterface.GetAllNetworkInterfaces();
            if (onlyActive)
                return adapters.Where(a => a.OperationalStatus == OperationalStatus.Up)
                               .Select(a => a.Name)
                               .ToList();
            return adapters.Select(a => a.Name).ToList();
        }
    }
}