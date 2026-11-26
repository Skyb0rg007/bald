# Prepare the pinned Chromium BaldPerf build (scripts/windows-perf.md): VS components, SDK debuggers,
# depot_tools, the pinned checkout and a full build that keeps response files. Idempotent; about two hours
# at -j 32. Run elevated after scripts/setup-windows.ps1; logs to D:\chromium-prep.log.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$log = 'D:\chromium-prep.log'
function Say($m) { "$(Get-Date -Format o) $m" | Out-File -Append -Encoding utf8 $log }
function Run($file, [string[]]$arguments, $cwd = $null) {
    Say "RUN $file $($arguments -join ' ')"
    $p = Start-Process -FilePath $file -ArgumentList $arguments -WorkingDirectory $(if ($cwd) { $cwd } else { (Get-Location).Path }) -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput D:\chromium-step.out -RedirectStandardError D:\chromium-step.err
    Get-Content D:\chromium-step.out, D:\chromium-step.err -Tail 40 -ErrorAction SilentlyContinue | Out-File -Append -Encoding utf8 $log
    if ($p.ExitCode -ne 0) { Say "FAILED exit $($p.ExitCode)"; throw "$file failed: $($p.ExitCode)" }
}
try {
    Say 'start'
    $revision = '775573f259685e606bca03d8e1fea309ec1c9f58'
    # 1. Visual Studio components Chromium needs beyond setup-windows.ps1.
    $vsInstaller = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vs_installer.exe'
    Run $vsInstaller @('modify', '--installPath', 'C:\BuildTools', '--add', 'Microsoft.VisualStudio.Component.VC.ATLMFC',
        '--add', 'Microsoft.VisualStudio.Component.Windows11SDK.28000', '--quiet', '--norestart', '--nocache')
    # SDK debugging tools (dbghelp.dll); the runbook installs them with the SDK
    # installer's OptionId.WindowsDesktopDebuggers feature.
    if (-not (Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\dbghelp.dll' -ErrorAction SilentlyContinue)) {
        # Windows SDK 10.0.28000.2957 installer, from the official downloads page.
        $sdk = 'D:\winsdksetup-28000.exe'
        if (-not (Test-Path $sdk)) { Invoke-WebRequest 'https://go.microsoft.com/fwlink/?linkid=2382519' -OutFile $sdk }
        $signature = Get-AuthenticodeSignature $sdk
        Say "SDK installer signature: $($signature.Status) $($signature.SignerCertificate.Subject)"
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            throw 'Windows SDK installer signature is not a valid Microsoft signature'
        }
        Run $sdk @('/features', 'OptionId.WindowsDesktopDebuggers', '/quiet', '/norestart')
    }
    # 2. depot_tools.
    if (-not (Test-Path C:\src\depot_tools\gclient.bat)) {
        Run 'C:\Program Files\Git\cmd\git.exe' @('clone', 'https://chromium.googlesource.com/chromium/tools/depot_tools.git', 'C:\src\depot_tools')
    }
    # Git under depot_tools insists on a global config file.
    if (-not (Test-Path "$env:USERPROFILE\.gitconfig")) { New-Item -ItemType File "$env:USERPROFILE\.gitconfig" | Out-Null }
    $env:DEPOT_TOOLS_WIN_TOOLCHAIN = '0'
    $env:vs2026_install = 'C:\BuildTools'
    $env:PATH = "C:\src\depot_tools;$env:PATH"
    # 3. The pinned checkout.
    New-Item -ItemType Directory -Force D:\chromium | Out-Null
    if (-not (Test-Path D:\chromium\src\.git)) {
        Run 'cmd.exe' @('/c', 'fetch --no-history --nohooks chromium') 'D:\chromium'
    }
    Run 'C:\Program Files\Git\cmd\git.exe' @('-C', 'D:\chromium\src', 'fetch', '--depth', '1', 'origin', $revision)
    Run 'C:\Program Files\Git\cmd\git.exe' @('-C', 'D:\chromium\src', 'checkout', '-q', '--detach', $revision)
    # googlesource.com rate-limits parallel fetches (HTTP 429): few jobs, retries.
    for ($attempt = 1; ; $attempt++) {
        try { Run 'cmd.exe' @('/c', 'gclient sync -D --nohooks --no-history --force --jobs 4') 'D:\chromium\src'; break }
        catch { if ($attempt -ge 3) { throw }; Say "retrying gclient sync after a pause"; Start-Sleep -Seconds 300 }
    }
    Run 'cmd.exe' @('/c', 'gclient runhooks') 'D:\chromium\src'
    # 4. GN arguments from the runbook, then the build with response files kept.
    New-Item -ItemType Directory -Force D:\chromium\src\out\BaldPerf | Out-Null
    @'
is_component_build = false
is_debug = false
symbol_level = 2
use_thin_lto = false
use_remoteexec = false
target_cpu = "x64"
'@ | Set-Content -Encoding ascii D:\chromium\src\out\BaldPerf\args.gn
    Run 'cmd.exe' @('/c', 'gn gen out\BaldPerf') 'D:\chromium\src'
    Run 'cmd.exe' @('/c', 'autoninja -C out\BaldPerf -j 32 -d keeprsp chrome') 'D:\chromium\src'
    Say 'DONE'
} catch {
    Say "ERROR $_"
    exit 1
}
