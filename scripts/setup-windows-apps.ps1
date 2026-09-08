# Additional runtime prerequisite for Godot on Windows Server Core.
# Load windows-env.ps1 separately for the compiler and debugger toolchain.
[CmdletBinding()]
param([string]$Results = "$env:ProgramData\bald\appcompat")
$ErrorActionPreference = 'Stop'
if (Test-Path "$env:WINDIR\System32\dinput8.dll") {
    Write-Output 'Godot DirectInput runtime is available.'
    exit 0
}
$type = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').InstallationType
if ($type -ne 'Server Core') {
    throw 'DirectInput is missing. Repair the Windows installation before running the Godot corpus.'
}
# Windows Update capability acquisition rejects the noninteractive SSH user
# token on this host. Use a temporary SYSTEM task, as for Chromium runtime probes.
$id = [guid]::NewGuid().ToString('N')
$directory = Join-Path $Results $id
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$command = Join-Path $directory 'install.cmd'
$log = Join-Path $directory 'install.log'
$status = Join-Path $directory 'exit.txt'
@"
@echo off
dism.exe /Online /Add-Capability /CapabilityName:ServerCore.AppCompatibility~~~~0.0.1.0 /NoRestart > "$log" 2>&1
echo %ERRORLEVEL% > "$status"
"@ | Set-Content -Path $command -Encoding Ascii
$name = "Bald-AppCompatibility-$id"
$registered = $false
try {
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $command + '"')
    Register-ScheduledTask -TaskName $name -Action $action -User SYSTEM -RunLevel Highest | Out-Null
    $registered = $true
    Start-ScheduledTask -TaskName $name
    Write-Output "Installing application compatibility; log: $log"
    $deadline = (Get-Date).AddMinutes(30)
    while (-not (Test-Path $status)) {
        if ((Get-Date) -gt $deadline) {
            throw "Installation is still running. Inspect $log and task $name before retrying."
        }
        Start-Sleep -Seconds 2
    }
    $code = [int](Get-Content $status -Raw)
    if ($code -eq 3010) {
        Write-Output 'Installation completed. Restart Windows before preparing or benchmarking Godot.'
        exit 3010
    }
    if ($code -ne 0) { throw "Application compatibility installation failed ($code): $log" }
    if (-not (Test-Path "$env:WINDIR\System32\dinput8.dll")) {
        throw 'Application compatibility installed but DirectInput is still missing; inspect the installation log.'
    }
    Write-Output 'Godot DirectInput runtime is available.'
} finally {
    # Do not remove an active servicing task on timeout: it remains inspectable.
    if ($registered -and (Test-Path $status)) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
}
