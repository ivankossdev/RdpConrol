#Requires -RunAsAdministrator
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$serviceName = "RdpConrol"

$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -eq $service) {
    Write-Host "Служба $serviceName не установлена."
    return
}

if ($service.Status -ne "Stopped") {
    Stop-Service -Name $serviceName -Force -ErrorAction Stop
    $service.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(120))
}

& sc.exe delete $serviceName | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Не удалось удалить службу $serviceName (код $LASTEXITCODE)."
}

Write-Host "Служба $serviceName удалена."
Write-Host "Настройки, логи и правило Windows Firewall остаются на диске/в системе; при необходимости удалите их вручную."
Write-Host "Например: $env:ProgramData\RdpConrol"
