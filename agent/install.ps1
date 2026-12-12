param()

$ErrorActionPreference = 'Stop'
$agentDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$nodeCommand = Get-Command node -ErrorAction SilentlyContinue

if (-not $nodeCommand) {
    throw 'Node.js 18.15 or newer must be installed before installing the ZeroShield Agent.'
}
$nodeVersion = (& $nodeCommand.Source --version).Trim().TrimStart('v')
if ([version]$nodeVersion -lt [version]'18.15.0') {
    throw 'Node.js 18.15 or newer must be installed before installing the ZeroShield Agent.'
}
$stateDirectory = Join-Path $env:APPDATA 'ZeroShield'
if (-not (Test-Path -LiteralPath (Join-Path $stateDirectory 'agent-config.json'))) {
    throw 'Enroll this Windows device first by running: node .\index.js enroll --api-url https://your-zeroshield-host/api'
}

$taskName = 'ZeroShield Agent'
$action = New-ScheduledTaskAction `
    -Execute $nodeCommand.Source `
    -Argument ('"{0}" run' -f (Join-Path $agentDirectory 'index.js')) `
    -WorkingDirectory $agentDirectory
$trigger = New-ScheduledTaskTrigger -AtLogOn -User ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)
$principal = New-ScheduledTaskPrincipal `
    -UserId ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) `
    -LogonType Interactive `
    -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Host 'ZeroShield Agent task installed and started for the current Windows user.'
Write-Host 'Use .\stop.ps1 to stop it or .\uninstall.ps1 to remove the task and local agent credentials.'
