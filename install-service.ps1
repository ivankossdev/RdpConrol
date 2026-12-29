#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$ExePath = ""
)

$ErrorActionPreference = "Stop"
$serviceName = "RdpConrol"

if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $sameFolderExe = Join-Path $PSScriptRoot "RdpConrol.exe"
    if (Test-Path -LiteralPath $sameFolderExe) {
        $ExePath = $sameFolderExe
    }
    else {
        $ExePath = Join-Path $PSScriptRoot "RdpConrol\bin\Release\net10.0-windows\RdpConrol.exe"
    }
}

if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "Не найден исполняемый файл: $ExePath. Сначала соберите проект: dotnet build RdpConrol.sln -c Release"
}

$exe = (Resolve-Path -LiteralPath $ExePath).Path
$exeDirectory = Split-Path -Parent $exe
$runtimeConfig = Join-Path $exeDirectory "RdpConrol.runtimeconfig.json"
if ((Test-Path -LiteralPath $runtimeConfig) -and (-not (Test-Path -LiteralPath (Join-Path $exeDirectory "RdpConrol.dll")))) {
    Write-Warning "Рядом с exe найден RdpConrol.runtimeconfig.json, но отсутствует RdpConrol.dll. Скопируйте всё содержимое выходной папки."
}

if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw "Служба $serviceName уже установлена. Сначала удалите её: .\uninstall-service.ps1"
}

$quotedExe = '"' + $exe + '"'
$binPath = $quotedExe + " --service"

New-Service `
    -Name $serviceName `
    -BinaryPathName $binPath `
    -DisplayName "RdpConrol — мониторинг RDP и защита от перебора" `
    -StartupType Automatic | Out-Null

& sc.exe description $serviceName "Читает журнал безопасности Windows, отслеживает RDP-входы и блокирует IP атакующих через Windows Firewall." | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Не удалось задать описание службы (код $LASTEXITCODE)."
}

& sc.exe failure $serviceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Не удалось настроить автоматический перезапуск службы (код $LASTEXITCODE)."
}

try {
    Start-Service -Name $serviceName -ErrorAction Stop
}
catch {
    throw ("Служба установлена, но не запустилась: " + $_.Exception.Message +
        " Проверьте appsettings.json рядом с exe и журнал " +
        (Join-Path $env:ProgramData "RdpConrol\service-errors.log"))
}

Start-Sleep -Seconds 2
$service = Get-Service -Name $serviceName
if ($service.Status -ne "Running") {
    throw ("Служба установлена, но не перешла в состояние Running (сейчас: $($service.Status)). " +
        "Проверьте appsettings.json и журнал " +
        (Join-Path $env:ProgramData "RdpConrol\service-errors.log"))
}

Write-Host "Служба $serviceName установлена и запущена. Состояние: $($service.Status)."
Write-Host "Путь к exe: $exe"
Write-Host "Панель управления: запустите этот же RdpConrol.exe от имени администратора."
