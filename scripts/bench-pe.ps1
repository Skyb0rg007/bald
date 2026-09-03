# Native Windows entry point for the PE/COFF linker comparison harness.

[CmdletBinding()]
param(
    [ValidateRange(2, 5000)]
    [int]$Objects = 200,

    [ValidateRange(1, 1000)]
    [int]$Runs = 15,

    [ValidateRange(0, 100)]
    [int]$Warmups = 3,

    [Alias('Bald')]
    [string]$Candidate = (Join-Path $PSScriptRoot '..\target\release\bald.exe'),

    [string]$Baseline = $env:BALD_BASELINE,
    [string]$Main = $env:BALD_MAIN,
    [string]$Kernel32 = '',
    [string]$WorkRoot = $env:BALD_BENCH_ROOT,
    [string]$ResultPath = '',
    [switch]$DebugInfo,
    [switch]$RadLargePages,
    [switch]$AllowBusyHost,
    [switch]$BaldOnly,
    [switch]$SkipRad,
    [switch]$SkipLld,
    [switch]$SkipMsvc
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'bench-pe.ps1 must run on Windows'
}

$uv = (Get-Command uv.exe -ErrorAction Stop).Source
$python = Join-Path $PSScriptRoot 'bench-pe.py'
$arguments = @(
    'run', '--managed-python', '--python', '3.13', '--script', $python,
    '--objects', "$Objects",
    '--runs', "$Runs",
    '--warmups', "$Warmups",
    '--candidate', $Candidate
)
foreach ($pair in @(
    @('--baseline', $Baseline),
    @('--main', $Main),
    @('--kernel32', $Kernel32),
    @('--work-root', $WorkRoot),
    @('--result-path', $ResultPath)
)) {
    if ($pair[1]) {
        $arguments += $pair
    }
}
foreach ($pair in @(
    @('--debug-info', $DebugInfo),
    @('--rad-large-pages', $RadLargePages),
    @('--allow-busy-host', $AllowBusyHost),
    @('--bald-only', $BaldOnly),
    @('--skip-rad', $SkipRad),
    @('--skip-lld', $SkipLld),
    @('--skip-msvc', $SkipMsvc)
)) {
    if ($pair[1]) {
        $arguments += $pair[0]
    }
}

& $uv @arguments
if ($LASTEXITCODE -ne 0) {
    throw "native PE benchmark failed with exit code $LASTEXITCODE"
}
