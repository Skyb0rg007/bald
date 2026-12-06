# Configure the current PowerShell process for native Windows Bald work.
# Dot-source this file so that its environment changes remain in the shell:
#
#   . .\scripts\windows-env.ps1

[CmdletBinding()]
param([switch]$Quiet)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'windows-env.ps1 must run on Windows'
}

function Add-ProcessPath {
    param([Parameter(Mandatory)] [string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $entries = @($env:PATH -split ';' | Where-Object { $_ })
    if (-not ($entries | Where-Object {
        $_.TrimEnd('\').Equals($full, [StringComparison]::OrdinalIgnoreCase)
    })) {
        $env:PATH = "$full;$env:PATH"
    }
}

function Import-VsDevEnvironment {
    $programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
    $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw 'Visual Studio locator not found; run scripts\setup-windows.ps1 from an elevated shell'
    }

    # Consume all output before checking the exit code. Select-Object -First
    # can stop vswhere early with exit -1 in Windows PowerShell 5.1.
    $installation = (& $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath)
    if ($LASTEXITCODE -ne 0 -or -not $installation) {
        throw 'Visual Studio C++ x64 tools are not installed'
    }
    $devCmd = Join-Path $installation 'Common7\Tools\VsDevCmd.bat'
    if (-not (Test-Path -LiteralPath $devCmd -PathType Leaf)) {
        throw "Visual Studio developer environment not found at $devCmd"
    }

    $command = "`"$devCmd`" -no_logo -arch=x64 -host_arch=x64 >nul && set"
    $lines = & $env:ComSpec /d /s /c $command
    if ($LASTEXITCODE -ne 0) {
        throw 'Visual Studio developer environment failed to initialize'
    }
    foreach ($line in $lines) {
        if ($line -match '^([^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
        }
    }
    # VsDevCmd can expose the x86 DIA DLL first even in an x64 environment.
    # Native llvm-pdbutil uses registration-free COM and needs the matching DLL.
    Add-ProcessPath (Join-Path $installation 'DIA SDK\bin\amd64')
}

$nativeLlvmRoot = [Environment]::GetEnvironmentVariable('BALD_NATIVE_LLVM', 'User')
$uvRoot = [Environment]::GetEnvironmentVariable('BALD_UV', 'User')
$radRoot = [Environment]::GetEnvironmentVariable('BALD_RADLINK', 'User')
$peLtoRoot = [Environment]::GetEnvironmentVariable('BALD_PE_LTO_SDK', 'User')
$msys2Root = [Environment]::GetEnvironmentVariable('BALD_MSYS2', 'User')

# VsDevCmd preserves its inherited PATH but prepends the MSVC/SDK tools. Add
# our portable tools afterwards so this pinned clang wins over any optional
# Visual Studio LLVM component. A shell that already has the x64 environment
# keeps it: each VsDevCmd run prepends its tools again, and a few repeats
# exceed cmd's command-line limit ("The input line is too long").
if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64' -or $env:VSCMD_ARG_HOST_ARCH -ne 'x64') {
    Import-VsDevEnvironment
}
foreach ($path in @(
    (Join-Path $env:USERPROFILE '.cargo\bin'),
    $radRoot,
    $uvRoot,
    $(if ($nativeLlvmRoot) { Join-Path $nativeLlvmRoot 'bin' }),
    # Its LTO.dll shares LLVM with Bald's helper; the release copy cannot.
    $(if ($peLtoRoot) { Join-Path $peLtoRoot 'install\bin' })
)) {
    if ($path) {
        Add-ProcessPath $path
    }
}

# MinGW GCC and GNU binutils serve the tests that name them. Place them after
# the pinned LLVM and MSVC tools so they never shadow those, but ahead of any
# directory holding same-named runtime DLLs: Git Bash puts Git's UCRT
# libintl/zlib/libzstd first, and MSYS2's msvcrt binutils crash on them.
if ($msys2Root) {
    $mingwBin = Join-Path $msys2Root 'mingw64\bin'
    if (Test-Path -LiteralPath $mingwBin -PathType Container) {
        $runtimeDlls = @('libintl-8.dll', 'libiconv-2.dll', 'zlib1.dll', 'libzstd.dll', 'libwinpthread-1.dll', 'libgcc_s_seh-1.dll', 'libstdc++-6.dll')
        $entries = @($env:PATH -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $mingwBin })
        $at = $entries.Count
        for ($i = 0; $i -lt $entries.Count; $i++) {
            $entry = $entries[$i]
            if ($runtimeDlls | Where-Object { Test-Path -LiteralPath (Join-Path $entry $_) -PathType Leaf }) {
                $at = $i
                break
            }
        }
        $env:PATH = (@($entries | Select-Object -First $at) + $mingwBin + @($entries | Select-Object -Skip $at)) -join ';'
    }
}

# Native LTO tests load this helper explicitly rather than through PATH.
$peLtoHelper = if ($peLtoRoot) {
    Get-ChildItem -Path (Join-Path $peLtoRoot 'install\bin') -Filter 'bald-lto-*.dll' `
        -ErrorAction SilentlyContinue | Select-Object -First 1
}
if ($peLtoHelper) {
    $env:BALD_TEST_LTO_ADAPTER = $peLtoHelper.FullName
}

$benchRoot = [Environment]::GetEnvironmentVariable('BALD_BENCH_ROOT', 'User')
if ($benchRoot -and (Test-Path -LiteralPath $benchRoot -PathType Container)) {
    $env:BALD_BENCH_ROOT = [IO.Path]::GetFullPath($benchRoot)
} else {
    [Environment]::SetEnvironmentVariable('BALD_BENCH_ROOT', $null, 'Process')
}
foreach ($name in @('BALD_BENCH_RESULTS', 'BALD_BASELINE', 'BALD_BASELINE_COMMIT',
    'BALD_MAIN', 'BALD_MAIN_COMMIT', 'BALD_DEFENDER_EXCLUSION')) {
    $value = [Environment]::GetEnvironmentVariable($name, 'User')
    [Environment]::SetEnvironmentVariable($name, $value, 'Process')
}

if (-not $Quiet) {
    $tools = @('cl.exe', 'link.exe', 'clang.exe', 'lld-link.exe', 'radlink.exe',
        'rustc.exe', 'cargo.exe', 'uv.exe')
    foreach ($tool in $tools) {
        $command = Get-Command $tool -ErrorAction SilentlyContinue
        if ($command) {
            Write-Host ("{0,-14} {1}" -f $tool, $command.Source)
        } else {
            Write-Warning "$tool is not available"
        }
    }
    if ($env:BALD_BENCH_ROOT) {
        Write-Host "benchmark root $env:BALD_BENCH_ROOT"
    } else {
        Write-Host 'benchmark root Windows temporary directory (no prepared NVMe volume found)'
    }
    if ($env:BALD_BASELINE) {
        Write-Host "Bald baseline  $env:BALD_BASELINE"
    }
    if ($env:BALD_MAIN) {
        Write-Host "Bald main      $env:BALD_MAIN"
    }
    if ($env:BALD_BENCH_RESULTS) {
        Write-Host "result archive $env:BALD_BENCH_RESULTS"
    }
}
