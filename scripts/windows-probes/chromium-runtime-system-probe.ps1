[CmdletBinding()]
param(
    [ValidateSet('reference','rad','bald','lld','rad-large-pages')][string[]]$Arms = @('reference','rad','bald'),
    [ValidateRange(1,600)][int]$WaitSeconds = 240,
    [string]$RuntimeScript = (Join-Path $PSScriptRoot 'chromium-runtime-probe.ps1'),
    [string]$Build = 'D:\chromium\src\out\BaldPerf',
    [string]$Images = $Build,
    [string]$Results = 'C:\Users\Administrator\bald-results\chromium-link'
)
$ErrorActionPreference = 'Stop'
$name = 'Bald-Chromium-Runtime-Probe'
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw 'Probe task already exists; inspect it before retrying' }
if (!(Test-Path $RuntimeScript)) { throw "Missing runtime probe: $RuntimeScript" }
$wrapper = Join-Path $Results 'runtime-system-wrapper.ps1'
@'
$ErrorActionPreference = 'Stop'
try {
  & '@SCRIPT@' -Arms @(@ARMS@) -Build '@BUILD@' -Images '@IMAGES@' -Results '@RESULTS@' *> '@RESULTS@\runtime-system.log'
  'passed' | Set-Content '@RESULTS@\runtime-system-status.txt'
  exit 0
} catch {
  $_ | Out-String | Add-Content '@RESULTS@\runtime-system.log'
  'failed' | Set-Content '@RESULTS@\runtime-system-status.txt'
  exit 1
}
'@.Replace('@ARMS@', (($Arms | ForEach-Object { "'$_'" }) -join ',')).Replace('@SCRIPT@', $RuntimeScript.Replace("'", "''")).Replace('@BUILD@', $Build.Replace("'", "''")).Replace('@IMAGES@', $Images.Replace("'", "''")).Replace('@RESULTS@', $Results.Replace("'", "''")) | Set-Content $wrapper -Encoding ASCII
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$wrapper`""
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
Start-ScheduledTask -TaskName $name
for ($i=0; $i -lt $WaitSeconds; $i++) {
  Start-Sleep -Seconds 1
  if ((Get-ScheduledTask -TaskName $name).State -ne 'Running') { break }
}
$state = (Get-ScheduledTask -TaskName $name).State
if ($state -eq 'Running') { throw 'Probe still running; inspect the task and logs before retrying' }
$info = Get-ScheduledTaskInfo -TaskName $name
$info | Select-Object LastTaskResult,LastRunTime
Unregister-ScheduledTask -TaskName $name -Confirm:$false
Get-Content "$Results\runtime-system.log" -Tail 30
if ($info.LastTaskResult -ne 0) { throw "Runtime task failed: $($info.LastTaskResult)" }
