[CmdletBinding()]
param(
    [ValidateSet('reference','rad','bald','lld','rad-large-pages')][string[]]$Arms = @('reference','rad','bald'),
    [string]$RunTag = ([DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')),
    [string]$Build = 'D:\chromium\src\out\BaldPerf',
    [string]$Images = $Build,
    [string]$Results = 'C:\Users\Administrator\bald-results\chromium-link'
)
$ErrorActionPreference = 'Stop'
$source = $Build
# Runtime copies hard-link the build's support files: keep them on its volume.
$runtimes = Join-Path (Split-Path -Qualifier $Build) 'bald-results'
foreach ($arm in $Arms) {
    $dll = if ($arm -eq 'reference') { "$Images\chrome.dll" } else { "$Images\chrome-$arm-check.dll" }
    $hash = (Get-FileHash $dll -Algorithm SHA256).Hash
    $runtime = "$runtimes\runtime-$arm-$($hash.Substring(0,12))-$RunTag"
    New-Item -ItemType Directory -Force $runtime | Out-Null
    Get-ChildItem $source -File | Where-Object { $_.Extension -in @('.dll','.exe','.pak','.bin','.dat','.manifest','.xml') -and $_.Name -notlike 'chrome*check*' -and $_.Name -notlike 'chrome-lld-repro*' -and $_.Name -ne 'chrome.dll' } | ForEach-Object {
        $target = Join-Path $runtime $_.Name
        if (!(Test-Path $target)) { New-Item -ItemType HardLink -Path $target -Target $_.FullName | Out-Null }
    }
    foreach ($dir in @('locales','resources','swiftshader')) {
        if (Test-Path "$source\$dir") {
            Get-ChildItem "$source\$dir" -File -Recurse | ForEach-Object {
                $target = Join-Path $runtime $_.FullName.Substring($source.Length+1)
                New-Item -ItemType Directory -Force (Split-Path $target) | Out-Null
                if (!(Test-Path $target)) { New-Item -ItemType HardLink -Path $target -Target $_.FullName | Out-Null }
            }
        }
    }
    # Keep this run independent of later diagnostic links that truncate their
    # output in place. Support files remain pinned; the candidate DLL is copied.
    if (!(Test-Path "$runtime\chrome.dll")) { Copy-Item -LiteralPath $dll -Destination "$runtime\chrome.dll" }
    $args = @('--headless','--disable-gpu','--no-first-run','--no-default-browser-check',"--user-data-dir=$runtimes\profile-system-$arm-$RunTag",'--dump-dom','about:blank')
    if ((Get-FileHash "$runtime\chrome.dll").Hash -ne (Get-FileHash $dll).Hash) {
        throw "$arm runtime DLL is stale; use a fresh runtime directory"
    }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = "$runtime\chrome.exe"
    $info.Arguments = $args -join ' '
    $info.WorkingDirectory = $runtime
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $info
    [void]$process.Start()
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $timedOut = !$process.WaitForExit(60000)
    if ($timedOut) {
        & taskkill.exe /PID $process.Id /T /F | Out-Null
        $process.WaitForExit()
    }
    [string]$dom = $stdout.Result
    [IO.File]::WriteAllText("$results\runtime-$arm.stdout.txt", $dom)
    [IO.File]::WriteAllText("$results\runtime-$arm.stderr.txt", $stderr.Result)
    $record = @{arm=$arm;exit_code=$process.ExitCode;timed_out=$timedOut;dom=$dom;arguments=$args;runtime=$runtime;dll_sha256=$hash;run_tag=$RunTag}
    $record | ConvertTo-Json | Set-Content "$results\runtime-$arm-$RunTag.json"
    $record | ConvertTo-Json | Set-Content "$results\runtime-$arm.json"
    if ($timedOut) { throw "$arm headless runtime timed out" }
    if ($process.ExitCode -ne 0) { throw "$arm exited with code $($process.ExitCode)" }
    if ($dom -notmatch '<html') { throw "$arm did not produce the expected DOM" }
    "$arm headless DOM check passed"
}
