namespace RdpMonitorApp
{
    /// <summary>
    /// Системные действия и состояние, которые RdpMonitor выполняет при срабатывании защиты.
    /// Выделены в интерфейс, чтобы оркестрацию можно было тестировать без реальных
    /// правил Windows Firewall, сетевых адаптеров и выключения компьютера.
    /// </summary>
    internal interface IRdpSystemActions
    {
        bool IsNetworkDisabled { get; }
        bool DisableNetwork(string? adapterName);
        bool EnableNetwork(string? adapterName);
        bool Shutdown(int delaySeconds);
        bool BlockIp(string ip, TimeSpan duration, out string error);
        void SetNetworkDisabled(bool disabled);
    }

    internal sealed class RdpSystemActions : IRdpSystemActions
    {
        private readonly FirewallBlocker _firewallBlocker;

        public RdpSystemActions(FirewallBlocker firewallBlocker)
        {
            ArgumentNullException.ThrowIfNull(firewallBlocker);
            _firewallBlocker = firewallBlocker;
        }

        public bool IsNetworkDisabled => MonitorStateStore.IsNetworkDisabled();

        public bool DisableNetwork(string? adapterName) => ShutdownHelper.DisableNetwork(adapterName);

        public bool EnableNetwork(string? adapterName) => ShutdownHelper.EnableNetwork(adapterName);

        public bool Shutdown(int delaySeconds) => ShutdownHelper.Shutdown(delaySeconds);

        public bool BlockIp(string ip, TimeSpan duration, out string error) => _firewallBlocker.BlockIp(ip, duration, out error);

        public void SetNetworkDisabled(bool disabled) => MonitorStateStore.SetNetworkDisabled(disabled);
    }
}
