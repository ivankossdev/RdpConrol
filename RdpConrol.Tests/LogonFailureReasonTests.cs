using RdpMonitorApp;

namespace RdpConrol.Tests;

public class LogonFailureReasonTests
{
    [Theory]
    [InlineData("0xC000006D", "0xC000006A", "Неверный пароль (0xC000006A)")]
    [InlineData("0xC000006D", "0xC0000064", "Пользователь не существует (0xC0000064)")]
    [InlineData("0xC0000234", "-", "Учётная запись заблокирована (0xC0000234)")]
    [InlineData("0xC0000072", "0x0", "Учётная запись отключена (0xC0000072)")]
    [InlineData("0xC000006D", "0x0", "Неверное имя пользователя или пароль (0xC000006D)")]
    [InlineData("0xC0000071", "0x0", "Срок действия пароля истёк (0xC0000071)")]
    public void Describe_UsesSubStatusAndFallsBackToStatus(string status, string subStatus, string expected)
    {
        Assert.Equal(expected, LogonFailureReason.Describe(status, subStatus));
    }

    [Theory]
    [InlineData("-", "-", "Причина не указана")]
    [InlineData("0x0", "0x0", "Причина не указана")]
    [InlineData("", null, "Причина не указана")]
    public void Describe_ReturnsFallbackWhenNoCode(string? status, string? subStatus, string expected)
    {
        Assert.Equal(expected, LogonFailureReason.Describe(status, subStatus));
    }

    [Fact]
    public void Describe_HandlesLowercaseAndUnknownCode()
    {
        Assert.Equal("Неверный пароль (0xC000006A)",
            LogonFailureReason.Describe("0xc000006d", "0xc000006a"));
        Assert.Equal("Неизвестная причина (0xC0001234)",
            LogonFailureReason.Describe("0xc0001234", "0x0"));
    }
}
