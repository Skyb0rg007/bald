# Native debugger regression for embedded and type-server CodeView PDBs. Requires a release
# Bald build, the Windows toolchain, and the SDK Debugging Tools component.
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $env:TEMP ('bald-pdb-' + [Guid]::NewGuid().ToString('N'))),
    [switch]$GcSections,
    [switch]$Icf,
    [switch]$TypeServer
)
$ErrorActionPreference = 'Stop'
[string[]]$gcFlags = if ($GcSections) { @('--gc-sections') } else { @() }
if ($Icf) { $gcFlags += '--icf=all' }
[string[]]$clangSections = if ($GcSections -or $Icf) { @('-ffunction-sections', '-fdata-sections') } else { @() }
[string[]]$msvcSections = if ($GcSections -or $Icf) { @('/Gy', '/Gw') } else { @() }
. (Join-Path $PSScriptRoot 'windows-env.ps1') -Quiet
$bald = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\target\release\bald.exe'))
$cdb = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\Debuggers\x64\cdb.exe'
if (-not (Test-Path $cdb)) { throw 'Install the Windows SDK Debugging Tools component (cdb.exe)' }
if (-not (Test-Path $bald)) { throw 'Run cargo build -p bald --release first' }
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path $OutputDirectory).Path
$cases = if ($TypeServer) { @('msvc_zi_od', 'msvc_zi_o2') } else { @('clang_o0', 'clang_o2', 'msvc_od', 'msvc_o2') }
foreach ($case in $cases) {
    $work = Join-Path $OutputDirectory $case
    New-Item -ItemType Directory -Force $work | Out-Null
    Push-Location $work
    try {
        Copy-Item (Join-Path $PSScriptRoot 'fixtures/debug-reader/*') .
        if ($GcSections) {
            @'
volatile int gc_unused_data = 99;
extern "C" __declspec(noinline) int gc_unused_function() {
    Shared unused = {gc_unused_data, nullptr};
    return unused.value;
}
'@ | Add-Content -Encoding Ascii first.cpp
        }
        if ($Icf) {
            $first = Get-Content -Raw first.cpp
            $first = $first.Replace('extern "C" int entry()', 'extern "C" __declspec(noinline) int helper_alias(Shared *);' + "`n" + 'extern "C" int entry()')
            $first.Replace('return helper(&local);', 'return helper(&local) + helper_alias(&local) - 42;') | Set-Content -Encoding Ascii first.cpp
            @'
extern "C" __declspec(noinline) int helper_alias(Shared *input) {
    volatile int answer = input->value + global_value;
    return answer + file_static + (input->next != nullptr);
}
'@ | Add-Content -Encoding Ascii second.cpp
        }
        if ($case.StartsWith('clang')) {
            $opt = if ($case -eq 'clang_o0') { '-O0' } else { '-O2' }
            foreach ($source in @('first', 'second')) {
                & clang.exe -c $opt @clangSections -g -gcodeview "$source.cpp" -o "$source.obj"
                if ($LASTEXITCODE) { throw "Clang failed for $source" }
            }
        } else {
            $opt = if ($case.EndsWith('_od')) { '/Od' } else { '/O2' }
            $debug = if ($TypeServer) { '/Zi' } else { '/Z7' }
            & cl.exe /nologo /c $debug /Fdcompiler.pdb $opt @msvcSections /GS- /Zl /GR- /EHs-c- first.cpp second.cpp
            if ($LASTEXITCODE) { throw 'MSVC compile failed' }
        }
        if ($GcSections) {
            # The GNU personality follows GNU ld's built-in KEEP(*(.pdata*)),
            # which roots every function with unwind records and the data it
            # reaches (crates/bald/tests/pe/gc.rs). Check collection through
            # the lld-link personality, whose /OPT:REF discards them.
            $opt = if ($Icf) { '/opt:ref,icf' } else { '/opt:ref,noicf' }
            & $bald -flavor link --no-fork /entry:entry /subsystem:console /nodefaultlib $opt /debug:full "/pdb:$case.pdb" "/out:$case.exe" first.obj second.obj
        } else {
            & $bald --no-fork @gcFlags -e entry "--pdb=$case.pdb" -o "$case.exe" first.obj second.obj
        }
        if ($LASTEXITCODE) { throw 'Bald link failed' }
        & "$work\$case.exe"
        if ($LASTEXITCODE -ne 42) { throw "Executable returned $LASTEXITCODE, expected 42" }
        & llvm-pdbutil.exe dump -summary -globals -publics -section-contribs -section-map -section-headers "$case.pdb" > llvm.txt
        if ($LASTEXITCODE) { throw 'LLVM could not read the PDB indexes' }
        if ($GcSections -and (Get-Content -Raw llvm.txt).Contains('gc_unused')) { throw 'Discarded symbols remain in the PDB indexes' }
        $commands = @'
.lines -e
.reload /f @MODULE@.exe
.echo CHECK_FUNCTION
x @MODULE@!helper
x @MODULE@!helper_alias
.echo CHECK_GLOBAL
x @MODULE@!global_value
?? @MODULE@!global_value
bp `@MODULE@!@SOURCE@:6`
g
.echo CHECK_LOCALS
dv /t
?? answer
?? input->value
?? file_static
.echo CHECK_STACK
k
.echo CHECK_TYPE
dt @MODULE@!Shared
q
'@
        $commands.Replace('@MODULE@', $case).Replace('@SOURCE@', "$work\second.cpp") | Set-Content -Encoding Ascii commands.txt
        & $cdb -y $work -cf "$work\commands.txt" "$work\$case.exe" > cdb.txt 2>&1
        $log = Get-Content -Raw cdb.txt
        foreach ($pattern in @('Breakpoint 0 hit', '0n42', '0n41', 'Ptr64 Shared', "$case!helper", "$case!entry", 'second.cpp @ 6', 'file_static')) {
            if (-not $log.Contains($pattern)) { throw "${case}: CDB output missing '$pattern'; inspect $work\cdb.txt" }
        }
        # Match result lines, not the debugger's echoed commands.
        foreach ($symbol in @('helper', 'global_value')) {
            $pattern = '(?m)^[0-9a-f`]+\s+' + [regex]::Escape("$case!$symbol") + '\b'
            if ($log -notmatch $pattern) { throw "${case}: symbol lookup failed for $symbol" }
        }
        if ($Icf) {
            $addresses = @{}
            foreach ($name in @('helper', 'helper_alias')) {
                $pattern = '(?m)^([0-9a-f`]+)\s+' + [regex]::Escape("$case!$name") + '\b'
                if ($log -notmatch $pattern) { throw "${case}: folded symbol lookup failed for $name" }
                $addresses[$name] = $Matches[1]
            }
            if ($addresses['helper'] -ne $addresses['helper_alias']) { throw "${case}: identical functions did not fold" }
        }
        foreach ($symbol in @('helper', 'entry')) {
            $pattern = '(?m)^[0-9a-f` ]+\s+' + [regex]::Escape("$case!$symbol") + '\b'
            if ($log -notmatch $pattern) { throw "${case}: stack lookup failed for $symbol" }
        }
        if ($log -notmatch '(?m)^int 0n1\s*$') { throw "${case}: global value lookup failed" }
        Write-Output "${case}: image, symbol lookup, source breakpoint, locals, stack, and type checks passed"
    } finally { Pop-Location }
}
Write-Output "PDB validation logs: $OutputDirectory"
