# Native Windows PE/COFF linker benchmark.
#
# Generates a chain of independently compiled COFF objects, links fresh output
# files with bald and lld-link in alternating order, then executes both images
# before accepting any timing. Bald's cache is disabled so every sample is a
# full link. Process startup and output creation are charged to both linkers.

[CmdletBinding()]
param(
    [ValidateRange(2, 5000)]
    [int]$Objects = 200,

    [ValidateRange(1, 1000)]
    [int]$Runs = 15,

    [string]$Bald = (Join-Path $PSScriptRoot '..\target\release\bald.exe'),

    [string]$Kernel32 = '',

    [string]$WorkRoot = $(
        $configured = [Environment]::GetEnvironmentVariable('BALD_BENCH_ROOT')
        if ($configured) { $configured } else { [IO.Path]::GetTempPath() }
    )
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'bench-pe.ps1 must run on Windows'
}

$Bald = [IO.Path]::GetFullPath($Bald)
if (-not (Test-Path -LiteralPath $Bald -PathType Leaf)) {
    throw "release linker not found at $Bald; run cargo build --release -p bald"
}
$clang = (Get-Command clang.exe -ErrorAction Stop).Source
$lld = (Get-Command lld-link.exe -ErrorAction Stop).Source
if ($Kernel32) {
    $kernel32 = [IO.Path]::GetFullPath($Kernel32)
} else {
    $kernel32 = $null
    foreach ($libraryRoot in @($env:LIB -split ';' | Where-Object { $_ })) {
        $candidate = Join-Path $libraryRoot 'kernel32.lib'
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $kernel32 = [IO.Path]::GetFullPath($candidate)
            break
        }
    }
}
if (-not $kernel32 -or -not (Test-Path -LiteralPath $kernel32 -PathType Leaf)) {
    throw 'Windows SDK kernel32.lib was not found; dot-source scripts\windows-env.ps1 first'
}
$WorkRoot = [IO.Path]::GetFullPath($WorkRoot)
[void](New-Item -ItemType Directory -Force -Path $WorkRoot)
$work = Join-Path $WorkRoot ("bald-pe-bench-{0}" -f [guid]::NewGuid())
[void](New-Item -ItemType Directory -Path $work)

function Invoke-Process {
    param(
        [Parameter(Mandatory)] [string]$File,
        [Parameter(Mandatory)] [string[]]$Arguments,
        [switch]$Timed
    )

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $File
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.CreateNoWindow = $true
    foreach ($argument in $Arguments) {
        [void]$start.ArgumentList.Add($argument)
    }

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $clock = [Diagnostics.Stopwatch]::StartNew()
    [void]$process.Start()
    # Drain both pipes while the child runs. Waiting first can deadlock when a
    # diagnostic exceeds Windows' small anonymous-pipe buffer.
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $clock.Stop()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    if ($process.ExitCode -ne 0) {
        throw "$File failed with exit $($process.ExitCode):`n$stdout$stderr"
    }
    if ($Timed) {
        return $clock.Elapsed.TotalMilliseconds
    }
}

function Remove-Output {
    param([Parameter(Mandatory)] [string]$Path)

    foreach ($target in @($Path, "$Path.bald-cache")) {
        Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $target) {
            throw "could not remove stale output $target (scanner or indexer lock?)"
        }
    }
}

function Measure-Link {
    param([Parameter(Mandatory)] [ValidateSet('bald', 'lld')] [string]$Linker)

    if ($Linker -eq 'bald') {
        $output = $baldOut
        Remove-Output $output
        $elapsed = Invoke-Process -Timed -File $Bald -Arguments @(
            '--no-fork', '-e', 'mainCRTStartup', '-o', $output, "@$inputsRsp"
        )
    } else {
        $output = $lldOut
        Remove-Output $output
        $elapsed = Invoke-Process -Timed -File $lld -Arguments @(
            '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib',
            "/out:$output", "@$inputsRsp"
        )
    }
    if (-not (Test-Path -LiteralPath $output -PathType Leaf) -or
        (Get-Item -LiteralPath $output).Length -eq 0) {
        throw "$Linker exited successfully without leaving a nonempty output (scanner quarantine?)"
    }
    return $elapsed
}

function Confirm-Image {
    param([Parameter(Mandatory)] [string]$Path)

    $process = [Diagnostics.Process]::Start($Path)
    $process.WaitForExit()
    $expected = $Objects -band 0xff
    if ($process.ExitCode -ne $expected) {
        throw "$Path returned $($process.ExitCode), expected $expected"
    }
}

function Median {
    param([Parameter(Mandatory)] [double[]]$Values)

    $sorted = @($Values | Sort-Object)
    $middle = [int]($sorted.Count / 2)
    if (($sorted.Count -band 1) -ne 0) {
        return $sorted[$middle]
    }
    return ($sorted[$middle - 1] + $sorted[$middle]) / 2
}

function Percentile90 {
    param([Parameter(Mandatory)] [double[]]$Values)

    $sorted = @($Values | Sort-Object)
    $index = [Math]::Max(0, [Math]::Ceiling(0.9 * $sorted.Count) - 1)
    return $sorted[$index]
}

$oldCache = [Environment]::GetEnvironmentVariable('BALD_CACHE', 'Process')
try {
    Write-Host "Generating $Objects COFF objects in $work ..."
    $objectPaths = [Collections.Generic.List[string]]::new($Objects + 1)
    for ($i = 0; $i -lt $Objects; $i++) {
        $source = Join-Path $work "step$i.c"
        $object = Join-Path $work "step$i.obj"
        if ($i + 1 -lt $Objects) {
            $declaration = "extern int step$($i + 1)(int);"
            $body = "return step$($i + 1)(x + value$i);"
        } else {
            $declaration = ''
            $body = "return x + value$i;"
        }
        [IO.File]::WriteAllText(
            $source,
            "$declaration`nint value$i = 1;`nint step$i(int x) { $body }`n" +
                "const unsigned char pad$i[512] = { $($i -band 0xff) };`n"
        )
        Invoke-Process -File $clang -Arguments @(
            '--target=x86_64-pc-windows-msvc', '-O2', '-c',
            '-ffunction-sections', '-fdata-sections', $source, '-o', $object
        )
        $objectPaths.Add($object)
    }

    $mainSource = Join-Path $work 'main.c'
    $mainObject = Join-Path $work 'main.obj'
    [IO.File]::WriteAllText(
        $mainSource,
        "extern int step0(int);`n" +
            "__declspec(dllimport) void __stdcall ExitProcess(unsigned int);`n" +
            "void mainCRTStartup(void) { ExitProcess(step0(0) & 0xff); }`n"
    )
    Invoke-Process -File $clang -Arguments @(
        '--target=x86_64-pc-windows-msvc', '-O2', '-c',
        '-ffunction-sections', '-fdata-sections', $mainSource, '-o', $mainObject
    )
    $objectPaths.Add($mainObject)
    $objectPaths.Add($kernel32)

    $inputsRsp = Join-Path $work 'inputs.rsp'
    # Bald intentionally uses POSIX response-file quoting on every platform;
    # forward slashes avoid interpreting Windows path separators as escapes.
    [IO.File]::WriteAllLines(
        $inputsRsp,
        @($objectPaths | ForEach-Object { '"' + $_.Replace('\', '/') + '"' })
    )
    $baldOut = Join-Path $work 'bald.exe'
    $lldOut = Join-Path $work 'lld.exe'
    [Environment]::SetEnvironmentVariable('BALD_CACHE', '0', 'Process')

    [void](Measure-Link bald)
    [void](Measure-Link lld)
    Confirm-Image $baldOut
    Confirm-Image $lldOut

    $baldTimes = [Collections.Generic.List[double]]::new($Runs)
    $lldTimes = [Collections.Generic.List[double]]::new($Runs)
    for ($run = 0; $run -lt $Runs; $run++) {
        $order = if (($run -band 1) -eq 0) { @('bald', 'lld') } else { @('lld', 'bald') }
        foreach ($linker in $order) {
            $elapsed = Measure-Link $linker
            if ($linker -eq 'bald') {
                $baldTimes.Add($elapsed)
            } else {
                $lldTimes.Add($elapsed)
            }
        }
        Confirm-Image $baldOut
        Confirm-Image $lldOut
    }

    $baldBest = ($baldTimes | Measure-Object -Minimum).Minimum
    $lldBest = ($lldTimes | Measure-Object -Minimum).Minimum
    $baldMedian = Median @($baldTimes)
    $lldMedian = Median @($lldTimes)
    $baldP90 = Percentile90 @($baldTimes)
    $lldP90 = Percentile90 @($lldTimes)
    $pairedSpeedups = for ($i = 0; $i -lt $Runs; $i++) {
        $lldTimes[$i] / $baldTimes[$i]
    }
    Write-Host ("bald     best {0,8:N3} ms   median {1,8:N3} ms   p90 {2,8:N3} ms" -f `
        $baldBest, $baldMedian, $baldP90)
    Write-Host ("lld-link best {0,8:N3} ms   median {1,8:N3} ms   p90 {2,8:N3} ms" -f `
        $lldBest, $lldMedian, $lldP90)
    Write-Host ("speedup  best {0,8:N2}x     paired median {1,8:N2}x" -f `
        ($lldBest / $baldBest), (Median @($pairedSpeedups)))
    Write-Host ("spread   bald p90/best {0:N2}x   lld p90/best {1:N2}x" -f `
        ($baldP90 / $baldBest), ($lldP90 / $lldBest))
} finally {
    [Environment]::SetEnvironmentVariable('BALD_CACHE', $oldCache, 'Process')
    $resolvedWork = [IO.Path]::GetFullPath($work)
    $resolvedRoot = [IO.Path]::GetFullPath($WorkRoot).TrimEnd('\') + '\'
    if ($resolvedWork.StartsWith($resolvedRoot, [StringComparison]::OrdinalIgnoreCase) -and
        [IO.Path]::GetFileName($resolvedWork).StartsWith('bald-pe-bench-', [StringComparison]::Ordinal)) {
        Remove-Item -LiteralPath $resolvedWork -Recurse -Force -ErrorAction SilentlyContinue
    }
}
