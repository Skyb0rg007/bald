$ErrorActionPreference = 'Stop'

$version = '22.1.8'
$root = "$env:RUNNER_TEMP\llvm-$version"
$archive = "LLVM-$version-win64.exe"
$installer = Join-Path $env:RUNNER_TEMP $archive
$url = "https://github.com/llvm/llvm-project/releases/download/llvmorg-$version/$archive"
Invoke-WebRequest -Uri $url -OutFile $installer
$sha256 = '16e5709785fef73c854646241c4a92c5cd574318d1b33c63330dd7721903e55c'
if ((Get-FileHash $installer -Algorithm SHA256).Hash -ne $sha256) {
    throw 'LLVM installer checksum mismatch'
}
$result = Start-Process -FilePath $installer -Wait -PassThru -ArgumentList @('/S', "/D=$root")
if ($result.ExitCode -ne 0) {
    throw "LLVM installer failed with exit code $($result.ExitCode)"
}
$llvm = Join-Path $root 'bin'
$env:PATH = "$llvm;$env:PATH"
& (Join-Path $llvm 'clang.exe') --version
if ($LASTEXITCODE -ne 0) {
    throw 'Installed clang did not run'
}
Add-Content -Path $env:GITHUB_ENV -Value "BALD_NATIVE_LLVM=$root"
Add-Content -Path $env:GITHUB_PATH -Value $llvm
