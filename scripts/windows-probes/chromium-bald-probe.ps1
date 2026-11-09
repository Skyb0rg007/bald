# Diagnostic full-link replay. Reuses pinned input files and preserves originals.
[CmdletBinding()]
param(
    [string]$Repo = 'C:\src\bald',
    [string]$Build = 'D:\chromium\src\out\BaldPerf',
    [string]$Results = 'C:\Users\Administrator\bald-results\chromium-link'
)
$ErrorActionPreference = 'Stop'
. "$Repo\scripts\windows-env.ps1" -Quiet
$stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$stem = "$Results\bald-probe-$stamp"
$binary = "$Repo\target\release\bald.exe"
$original = (Get-Content "$Results\chrome-link-command.txt" -Raw).Trim()
$command = $original -replace '^\S+', $binary
$command = $command.Replace('/OUT:./chrome.dll', '/OUT:./chrome-bald-check.dll').Replace('/IMPLIB:./chrome.dll.lib', '/IMPLIB:./chrome-bald-check.dll.lib').Replace('/PDB:./chrome.dll.pdb', '/PDB:./chrome-bald-check.dll.pdb')
$command += ' --stats'
@('@echo off', "cd /d `"$Build`"", "$command 1>`"$stem.log`" 2>&1") | Set-Content "$stem.cmd" -Encoding ASCII
$watch = [Diagnostics.Stopwatch]::StartNew()
& cmd.exe /d /c "$stem.cmd"
$code = $LASTEXITCODE
$watch.Stop()
$record = [ordered]@{
    started_utc = $stamp
    exit_code = $code
    elapsed_seconds = $watch.Elapsed.TotalSeconds
    binary_sha256 = (Get-FileHash $binary -Algorithm SHA256).Hash
    revision = (& git -C $Repo rev-parse HEAD)
    working_tree = @(& git -C $Repo status --porcelain)
    command = $command
    log = "$stem.log"
    command_file = "$stem.cmd"
    comparison_validated = $false
}
$record | ConvertTo-Json -Depth 4 | Set-Content "$stem.json" -Encoding UTF8
Copy-Item "$stem.log" "$Results\bald-probe.log" -Force
Copy-Item "$stem.json" "$Results\bald-probe-latest.json" -Force
Get-Content "$stem.log" -Tail 30
"Bald exit code: $code; elapsed: $($watch.Elapsed.TotalSeconds) seconds; record: $stem.json"
exit $code
