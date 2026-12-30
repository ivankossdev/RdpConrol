#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Создаёт разрешающее правило Windows Firewall для входящего RDP по TCP.

.DESCRIPTION
    Создаёт или обновляет локальное входящее правило для порта RDP и, при
    необходимости, включает выбранные профили Windows Firewall. По умолчанию
    разрешает подключения только из локальной подсети. Доступ с конкретных
    адресов задаётся параметром RemoteAddress; открытие всему интернету
    требует явного -AllowAnyRemoteAddress.

.PARAMETER Port
    TCP-порт RDP. Если не указан, берётся из реестра (обычно 3389).

.PARAMETER RemoteAddress
    Разрешённые адреса источников: IP, подсеть, диапазон или LocalSubnet.
    Несколько значений перечисляются через запятую.

.PARAMETER Profiles
    Профили, к которым применяется правило. По умолчанию все три.

.PARAMETER RuleName
    Служебное имя создаваемого правила.

.PARAMETER EnableFirewall
    Включить выбранные профили Windows Firewall. Правило создаётся до включения.

.PARAMETER AllowAnyRemoteAddress
    Явно разрешает указать Any или Internet в RemoteAddress.

.PARAMETER DisableBuiltInRdpRules
    Отключить встроенные правила RemoteDesktop-UserMode-In-TCP/UDP. Нужно,
    если они разрешают RDP более широкому кругу адресов, чем RemoteAddress.

.PARAMETER Remove
    Удалить только правило, созданное этим скриптом. Брандмауэр не выключается.

.PARAMETER Status
    Показать порт RDP, состояние профилей и содержимое правила без изменений.

.EXAMPLE
    .\set-rdp-firewall.ps1 -RemoteAddress 203.0.113.10 -EnableFirewall

    Разрешить RDP только с 203.0.113.10 и включить все профили брандмауэра.

.EXAMPLE
    .\set-rdp-firewall.ps1 -RemoteAddress 203.0.113.10,192.168.1.0/24 -EnableFirewall

    Разрешить RDP с внешнего IP и из локальной подсети.

.EXAMPLE
    .\set-rdp-firewall.ps1 -Status

    Только показать текущее состояние.

.EXAMPLE
    .\set-rdp-firewall.ps1 -Remove

    Удалить правило, созданное скриптом.
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(0, 65535)]
    [int]$Port = 0,

    [ValidateNotNullOrEmpty()]
    [string[]]$RemoteAddress = @('LocalSubnet'),

    [ValidateSet('Domain', 'Private', 'Public')]
    [string[]]$Profiles = @('Domain', 'Private', 'Public'),

    [ValidateNotNullOrEmpty()]
    [string]$RuleName = 'RdpConrol_Allow_RDP_TCP',

    [switch]$EnableFirewall,
    [switch]$AllowAnyRemoteAddress,
    [switch]$DisableBuiltInRdpRules,
    [switch]$Remove,
    [switch]$Status
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$rdpTcpKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$builtInRdpRuleNames = @('RemoteDesktop-UserMode-In-TCP', 'RemoteDesktop-UserMode-In-UDP')

function Get-RdpPortNumber {
    if ($Port -gt 0) {
        return $Port
    }

    $value = (Get-ItemProperty -LiteralPath $rdpTcpKey -Name PortNumber -ErrorAction Stop).PortNumber
    if ($null -eq $value) {
        return 3389
    }

    return [int]$value
}

function Get-EnabledBuiltInRdpRules {
    $result = @()
    foreach ($name in $builtInRdpRuleNames) {
        $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $rule -and [string]$rule.Enabled -eq 'True' -and [string]$rule.Action -eq 'Allow') {
            $result += $rule
        }
    }
    return $result
}

function Write-RdpFirewallState {
    param([int]$EffectivePort)

    Write-Host ''
    Write-Host "Порт RDP (TCP): $EffectivePort"

    $profilesState = @(Get-NetFirewallProfile | Where-Object { $Profiles -contains $_.Name })
    $profilesState |
        Select-Object Name, Enabled, AllowLocalFirewallRules |
        Format-Table -AutoSize |
        Out-String |
        Write-Host

    $rule = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
    if ($null -eq $rule) {
        Write-Host "Правило '$RuleName' не найдено."
        return
    }

    $portFilter = $rule | Get-NetFirewallPortFilter
    $addressFilter = $rule | Get-NetFirewallAddressFilter

    Write-Host "Правило: $($rule.DisplayName) [$($rule.Name)]"
    Write-Host "  Enabled=$($rule.Enabled), Direction=$($rule.Direction), Action=$($rule.Action)"
    Write-Host "  Profiles=$($rule.Profile)"
    Write-Host "  Protocol=$($portFilter.Protocol), LocalPort=$($portFilter.LocalPort)"
    Write-Host "  RemoteAddress=$(@($addressFilter.RemoteAddress) -join ', ')"

    $enabledBuiltIns = @(Get-EnabledBuiltInRdpRules)
    if ($enabledBuiltIns.Count -gt 0) {
        Write-Warning ("Включены встроенные правила RDP: $(@($enabledBuiltIns | ForEach-Object { $_.Name }) -join ', '). " +
            'Они могут разрешать доступ к RDP шире указанного RemoteAddress. ' +
            'Для ограничения используйте -DisableBuiltInRdpRules.')
    }
}

$effectivePort = Get-RdpPortNumber

if ($Status) {
    if ($Remove -or $EnableFirewall) {
        throw 'Параметр -Status нельзя сочетать с -Remove или -EnableFirewall.'
    }

    Write-RdpFirewallState -EffectivePort $effectivePort
    return
}

if ($Remove) {
    if ($EnableFirewall) {
        throw 'Параметр -Remove нельзя сочетать с -EnableFirewall.'
    }

    $existingRule = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
    if ($null -eq $existingRule) {
        Write-Host "Правило '$RuleName' уже отсутствует."
        return
    }

    if ($PSCmdlet.ShouldProcess($RuleName, 'Удалить разрешающее правило входящего RDP')) {
        $existingRule | Remove-NetFirewallRule
        Write-Host "Правило '$RuleName' удалено. Профили Windows Firewall не изменялись."
    }
    return
}

$RemoteAddress = @($RemoteAddress | ForEach-Object { $_.Trim() })
if ($RemoteAddress.Count -eq 0 -or @($RemoteAddress | Where-Object { $_ -eq '' }).Count -gt 0) {
    throw 'Параметр RemoteAddress содержит пустое значение.'
}

$isAnyRemote = @($RemoteAddress | Where-Object { $_ -match '^(Any|Internet|\*)$' }).Count -gt 0
if ($isAnyRemote -and -not $AllowAnyRemoteAddress) {
    throw ('Указан широкий источник (Any/Internet). Это откроет RDP всему интернету. ' +
        'Для осознанного открытия добавьте -AllowAnyRemoteAddress; лучше укажите доверенные IP.')
}

$description = 'Разрешает входящий RDP по TCP. Локальное правило создано скриптом set-rdp-firewall.ps1.'
$displayName = "RdpConrol: разрешить RDP TCP $effectivePort"
$existingRule = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
$action = if ($null -eq $existingRule) { 'Создать' } else { 'Обновить' }
$target = "$RuleName; TCP $effectivePort; источники: $($RemoteAddress -join ', '); профили: $($Profiles -join ', ')"

if ($PSCmdlet.ShouldProcess($target, "$action разрешающее правило RDP")) {
    if ($null -eq $existingRule) {
        New-NetFirewallRule `
            -Name $RuleName `
            -DisplayName $displayName `
            -Description $description `
            -Direction Inbound `
            -Action Allow `
            -Protocol TCP `
            -LocalPort $effectivePort `
            -RemoteAddress $RemoteAddress `
            -Profile $Profiles `
            -Enabled True | Out-Null
    }
    else {
        $existingRule | Set-NetFirewallRule `
            -NewDisplayName $displayName `
            -Description $description `
            -Direction Inbound `
            -Action Allow `
            -Protocol TCP `
            -LocalPort $effectivePort `
            -RemoteAddress $RemoteAddress `
            -Profile $Profiles `
            -Enabled True
    }

    Write-Host "Правило '$RuleName' настроено: входящий TCP $effectivePort, источники: $($RemoteAddress -join ', ')."
}

if ($DisableBuiltInRdpRules) {
    $enabledBuiltIns = @(Get-EnabledBuiltInRdpRules)
    foreach ($builtInRule in $enabledBuiltIns) {
        if ($PSCmdlet.ShouldProcess([string]$builtInRule.Name, 'Отключить встроенное правило RDP')) {
            $builtInRule | Disable-NetFirewallRule
            Write-Host "Встроенное правило '$($builtInRule.Name)' отключено."
        }
    }
}

if ($EnableFirewall) {
    $disabledProfiles = @(Get-NetFirewallProfile |
        Where-Object { $Profiles -contains $_.Name -and -not $_.Enabled } |
        ForEach-Object { [string]$_.Name })

    if ($disabledProfiles.Count -eq 0) {
        Write-Host 'Выбранные профили Windows Firewall уже включены.'
    }
    elseif ($PSCmdlet.ShouldProcess(($disabledProfiles -join ', '), 'Включить профили Windows Firewall')) {
        Set-NetFirewallProfile -Profile $disabledProfiles -Enabled True
        Write-Host "Включены профили Windows Firewall: $($disabledProfiles -join ', ')."
    }
}

$allProfileState = @(Get-NetFirewallProfile | Where-Object { $Profiles -contains $_.Name })
$disabledLeft = @($allProfileState | Where-Object { -not $_.Enabled } | ForEach-Object { [string]$_.Name })
if ($disabledLeft.Count -gt 0) {
    Write-Warning ("Windows Firewall выключен для профилей: $($disabledLeft -join ', '). " +
        'Правило не действует, пока профили не включены. Запустите скрипт с -EnableFirewall.')
}

$localRulesBlocked = @($allProfileState |
    Where-Object { $_.AllowLocalFirewallRules -eq $false } |
    ForEach-Object { [string]$_.Name })
if ($localRulesBlocked.Count -gt 0) {
    Write-Warning ("Профили запрещают локальные правила: $($localRulesBlocked -join ', '). " +
        'Локальное правило из этого скрипта не будет применяться, пока политика это запрещает.')
}

Write-RdpFirewallState -EffectivePort $effectivePort
