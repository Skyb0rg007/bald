[CmdletBinding()]
param(
    [ValidateSet('reference','rad','bald','lld','rad-large-pages')][string[]]$Arms=@('reference','rad','bald'),
    [string]$Build = 'D:\chromium\src\out\BaldPerf',
    [string]$Images = $Build,
    [string]$Results = 'C:\Users\Administrator\bald-results\chromium-link'
)
$ErrorActionPreference='Stop'
# The checkout holds out\<build>; runtime state stays on the build's volume.
$source=(Resolve-Path (Join-Path $Build '..\..')).Path.Replace('\','/')
$runtimes=(Join-Path (Split-Path -Qualifier $Build) 'bald-results').Replace('\','/')
$savedPath=$env:PATH
$savedPythonHome=$env:PYTHONHOME
$savedPdbReader=$env:LLDB_USE_NATIVE_PDB_READER
try {
$env:LLDB_USE_NATIVE_PDB_READER='1'
& uv python install 3.11.16
if ($LASTEXITCODE) { throw 'Could not install LLDB Python 3.11 runtime' }
$python = ((& uv python find 3.11) | Out-String).Trim()
if ($LASTEXITCODE -or !$python) { throw 'Could not locate LLDB Python 3.11 runtime' }
$pythonDirectory = Split-Path $python
$env:PATH = "$pythonDirectory;$env:PATH"
$env:PYTHONHOME = $pythonDirectory
foreach ($arm in $Arms) {
$dll=if($arm -eq 'reference'){"$Images\chrome.dll"}else{"$Images\chrome-$arm-check.dll"}
$hash=(Get-FileHash $dll).Hash
$runtimeRecord=Get-Content "$Results\runtime-$arm.json" -Raw | ConvertFrom-Json
if ($runtimeRecord.dll_sha256 -ne $hash -or $runtimeRecord.exit_code -ne 0 -or $runtimeRecord.timed_out) { throw "Run a successful runtime probe for the current $arm DLL first" }
$runtime=$runtimeRecord.runtime
if (!(Test-Path "$runtime\chrome.exe")) { throw "Run the runtime probe for $arm first" }
if ((Get-FileHash "$runtime\chrome.dll").Hash -ne $hash) { throw "$arm runtime copy no longer matches the measured DLL" }
@'
settings set target.debug-file-search-paths "@IMAGES@" "@BUILD@"
settings set target.source-map @SOURCE@ @SOURCE@
target create "@RUNTIME@/chrome.exe"
breakpoint set --file chrome_main.cc --line 152
run --headless --disable-gpu --no-first-run --no-default-browser-check --user-data-dir=@RUNTIMES@/profile-lldb-@ARM@ --dump-dom about:blank
thread backtrace
frame variable --show-types params instance sandbox_info
frame variable params.instance params.minimal_browser_mode params.sandbox_info.wrapped_ptr_ sandbox_info
quit
'@.Replace('@SOURCE@',$source).Replace('@RUNTIMES@',$runtimes).Replace('@RUNTIME@',$runtime).Replace('@ARM@',$arm).Replace('@BUILD@',$Build).Replace('@IMAGES@',$Images) | Set-Content "$results\lldb-$arm-live.txt" -Encoding ASCII
& C:\bald-tools\llvm-22.1.8\bin\lldb.exe --batch -s "$results\lldb-$arm-live.txt" *> "$results\lldb-$arm-live.log"
$code=$LASTEXITCODE
"$arm LLDB live exit: $code"
Get-Content "$results\lldb-$arm-live.log" -Tail 100

$text=Get-Content "$results\lldb-$arm-live.log" -Raw
if ($code -ne 0 -or $text -notmatch '(?m)^\(HINSTANCE__ \*\) params.instance = 0x[0-9a-f]+' -or $text -notmatch '(?m)^\(bool\) params.minimal_browser_mode = false' -or $text -notmatch 'MainDllLoader::Launch' -or $text -notmatch 'wWinMain' -or $text -match 'Traceback \(most recent') { throw "$arm live debugger check failed" }
$wrapped=[regex]::Match($text, '(?m)^\(sandbox::SandboxInterfaceInfo \*\) params.sandbox_info.wrapped_ptr_ = (0x[0-9a-f]+)').Groups[1].Value
$parameter=[regex]::Match($text, '(?m)^\(sandbox::SandboxInterfaceInfo \*\) sandbox_info = (0x[0-9a-f]+)').Groups[1].Value
if (!$wrapped -or $wrapped -eq '0x0000000000000000' -or $wrapped -ne $parameter) { throw "$arm typed sandbox pointer mismatch" }
if ($text -notmatch 'stop reason = breakpoint 1.1' -or $text -notmatch 'at chrome_main.cc:152') { throw "$arm source breakpoint was not reached" }
@{arm=$arm;dll_sha256=$hash;pdb_sha256=(Get-FileHash "$dll.pdb").Hash;passed=$true;debugger='LLDB 22.1.8 native PDB reader';source='chrome/app/chrome_main.cc:152';typed_locals=@('params.instance','params.minimal_browser_mode','params.sandbox_info.wrapped_ptr_','sandbox_info');stack=@('ChromeMain','MainDllLoader::Launch','wWinMain');utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json | Set-Content "$results\debug-$arm.json"
"$arm source breakpoint, typed locals and stack passed"
}
} finally {
    $env:PATH=$savedPath
    $env:PYTHONHOME=$savedPythonHome
    $env:LLDB_USE_NATIVE_PDB_READER=$savedPdbReader
}
