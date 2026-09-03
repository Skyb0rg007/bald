# Bootstrap a native Windows Bald development and PE-linker benchmark host.
# Target: the Visual Studio 2022 Community on Windows Server 2025 Azure image.
# Safe to rerun. The optional Azure NVMe step formats only unused physical
# devices whose Azure model name contains "NVMe Direct Disk".

[CmdletBinding()]
param(
    [string]$ToolRoot = 'C:\bald-tools',
    [string]$GitUserName = '',
    [string]$GitUserEmail = '',
    [switch]$InitializeAzureNvme,
    [switch]$ExcludeBenchmarkFromDefender,
    [switch]$GrantLargePagePrivilege,
    [switch]$ResetBaseline,
    [switch]$SkipMainBuild,
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$SkipPowerPlan
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'setup-windows.ps1 must run on Windows'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$llvmMingwVersion = '20260616'
$llvmMingwSha256 = 'b9b68a4d276e16fa25802aaba458e4638f64b3884c290aaccdc2d87083b6ca35'
$nativeLlvmVersion = '22.1.8'
$nativeLlvmSha256 = '16e5709785fef73c854646241c4a92c5cd574318d1b33c63330dd7721903e55c'
$uvVersion = '0.12.8'
$uvSha256 = 'e07acf3f8a29fe41f9e04b799c3325cb0e0893836bb222bf102829b45c679ad6'
$radVersion = '0.9.28-alpha'
$radSha256 = 'fe24c82e56961847f7acccc6d1d037b2ddc272c92d8d54c9ba468700dc48685f'
$rustToolchain = '1.97.1'
$gnullvmToolchain = '1.97.1-x86_64-pc-windows-gnullvm'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not (Test-Path -LiteralPath (Join-Path $repoRoot '.git'))) {
    throw "setup script is not inside a Git checkout: $repoRoot"
}
$ToolRoot = [IO.Path]::GetFullPath($ToolRoot)
if ($ToolRoot -match '\s') {
    throw "ToolRoot must not contain whitespace (required by LLVM's silent installer): $ToolRoot"
}
$downloadRoot = Join-Path $ToolRoot 'downloads'
[void](New-Item -ItemType Directory -Force -Path $downloadRoot)

function Write-Step {
    param([Parameter(Mandatory)] [string]$Message)
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Grant-CurrentUserLargePagePrivilege {
    if (-not (Test-Administrator)) {
        throw '-GrantLargePagePrivilege requires an elevated PowerShell session'
    }
    if (-not ('Bald.WindowsAccountRights' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Bald {
    public static class WindowsAccountRights {
        [StructLayout(LayoutKind.Sequential)]
        private struct LsaObjectAttributes {
            public int Length;
            public IntPtr RootDirectory;
            public IntPtr ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor;
            public IntPtr SecurityQualityOfService;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LsaUnicodeString {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [DllImport("advapi32.dll", PreserveSig = true)]
        private static extern uint LsaOpenPolicy(
            IntPtr systemName,
            ref LsaObjectAttributes attributes,
            uint desiredAccess,
            out IntPtr policy);

        [DllImport("advapi32.dll", PreserveSig = true)]
        private static extern uint LsaAddAccountRights(
            IntPtr policy,
            IntPtr accountSid,
            ref LsaUnicodeString rights,
            uint count);

        [DllImport("advapi32.dll")]
        private static extern uint LsaNtStatusToWinError(uint status);

        [DllImport("advapi32.dll")]
        private static extern uint LsaClose(IntPtr policy);

        private static void Check(uint status, string operation) {
            if (status != 0) {
                throw new Win32Exception(
                    (int)LsaNtStatusToWinError(status), operation);
            }
        }

        public static void GrantCurrentUserLockMemory() {
            const uint PolicyCreateAccount = 0x00000010;
            const uint PolicyLookupNames = 0x00000800;
            var attributes = new LsaObjectAttributes();
            attributes.Length = Marshal.SizeOf(attributes);
            IntPtr policy;
            Check(LsaOpenPolicy(
                IntPtr.Zero,
                ref attributes,
                PolicyCreateAccount | PolicyLookupNames,
                out policy), "LsaOpenPolicy");

            IntPtr sid = IntPtr.Zero;
            IntPtr rightBuffer = IntPtr.Zero;
            try {
                SecurityIdentifier identifier = WindowsIdentity.GetCurrent().User;
                byte[] sidBytes = new byte[identifier.BinaryLength];
                identifier.GetBinaryForm(sidBytes, 0);
                sid = Marshal.AllocHGlobal(sidBytes.Length);
                Marshal.Copy(sidBytes, 0, sid, sidBytes.Length);

                const string rightName = "SeLockMemoryPrivilege";
                rightBuffer = Marshal.StringToHGlobalUni(rightName);
                var right = new LsaUnicodeString {
                    Buffer = rightBuffer,
                    Length = (ushort)(rightName.Length * 2),
                    MaximumLength = (ushort)((rightName.Length + 1) * 2),
                };
                Check(LsaAddAccountRights(policy, sid, ref right, 1),
                    "LsaAddAccountRights(SeLockMemoryPrivilege)");
            } finally {
                if (rightBuffer != IntPtr.Zero) Marshal.FreeHGlobal(rightBuffer);
                if (sid != IntPtr.Zero) Marshal.FreeHGlobal(sid);
                LsaClose(policy);
            }
        }
    }
}
'@
    }
    [Bald.WindowsAccountRights]::GrantCurrentUserLockMemory()
}

function Invoke-Native {
    param(
        [Parameter(Mandatory)] [string]$File,
        [string[]]$Arguments = @()
    )
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$File failed with exit code $LASTEXITCODE"
    }
}

function Get-VerifiedDownload {
    param(
        [Parameter(Mandatory)] [string]$Url,
        [Parameter(Mandatory)] [string]$Destination,
        [Parameter(Mandatory)] [string]$Sha256
    )

    $expected = $Sha256.ToLowerInvariant()
    if (Test-Path -LiteralPath $Destination -PathType Leaf) {
        $actual = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -eq $expected) {
            return
        }
        Remove-Item -LiteralPath $Destination -Force
    }

    Write-Host "downloading $Url"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destination
    } catch {
        Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
        throw
    }
    $actual = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Remove-Item -LiteralPath $Destination -Force
        throw "SHA-256 mismatch for $Url (expected $expected, got $actual)"
    }
}

function Install-ZipTool {
    param(
        [Parameter(Mandatory)] [string]$Archive,
        [Parameter(Mandatory)] [string]$InstallRoot,
        [Parameter(Mandatory)] [AllowEmptyString()] [string]$ArchiveRoot,
        [Parameter(Mandatory)] [string]$ExpectedFile
    )

    if (Test-Path -LiteralPath (Join-Path $InstallRoot $ExpectedFile) -PathType Leaf) {
        return
    }
    $stage = Join-Path $ToolRoot ('.extract-' + [IO.Path]::GetFileNameWithoutExtension($Archive))
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    [void](New-Item -ItemType Directory -Force -Path $stage)
    try {
        Expand-Archive -LiteralPath $Archive -DestinationPath $stage -Force
        $source = if ($ArchiveRoot) { Join-Path $stage $ArchiveRoot } else { $stage }
        if (-not (Test-Path -LiteralPath (Join-Path $source $ExpectedFile) -PathType Leaf)) {
            throw "archive $Archive did not contain $ExpectedFile"
        }
        Remove-Item -LiteralPath $InstallRoot -Recurse -Force -ErrorAction SilentlyContinue
        if ($ArchiveRoot) {
            Move-Item -LiteralPath $source -Destination $InstallRoot
        } else {
            [void](New-Item -ItemType Directory -Force -Path $InstallRoot)
            Get-ChildItem -LiteralPath $source | Move-Item -Destination $InstallRoot
        }
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Add-UserPathEntry {
    param([Parameter(Mandatory)] [string]$Path)

    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @($userPath -split ';' | Where-Object { $_ })
    if (-not ($entries | Where-Object {
        $_.TrimEnd('\').Equals($full, [StringComparison]::OrdinalIgnoreCase)
    })) {
        [Environment]::SetEnvironmentVariable('Path', (($entries + $full) -join ';'), 'User')
    }
    $processEntries = @($env:PATH -split ';' | Where-Object { $_ })
    if (-not ($processEntries | Where-Object {
        $_.TrimEnd('\').Equals($full, [StringComparison]::OrdinalIgnoreCase)
    })) {
        $env:PATH = "$full;$env:PATH"
    }
}

function Repair-UserPath {
    param([Parameter(Mandatory)] [string]$Path)

    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $userEntries = @([Environment]::GetEnvironmentVariable('Path', 'User') -split ';' |
        Where-Object {
            $_ -and -not $_.TrimEnd('\').Equals(
                $full, [StringComparison]::OrdinalIgnoreCase)
        })
    [Environment]::SetEnvironmentVariable('Path', ($userEntries -join ';'), 'User')
    $processEntries = @($env:PATH -split ';' | Where-Object {
        $_ -and -not $_.TrimEnd('\').Equals(
            $full, [StringComparison]::OrdinalIgnoreCase)
    })
    $env:PATH = $processEntries -join ';'
}

function Find-BenchmarkVolume {
    $volume = Get-Volume -ErrorAction SilentlyContinue |
        Where-Object { $_.FileSystemLabel -eq 'BALD_BENCH' -and $_.DriveLetter } |
        Select-Object -First 1
    return $volume
}

function Initialize-AzureBenchmarkVolume {
    if (-not (Test-Administrator)) {
        throw '-InitializeAzureNvme requires an elevated PowerShell session'
    }

    $existing = Find-BenchmarkVolume
    if ($existing) {
        return $existing
    }
    $raw = @(Get-PhysicalDisk -CanPool $true | Where-Object {
        $_.FriendlyName -like '*NVMe Direct Disk*'
    })
    if ($raw.Count -eq 0) {
        throw 'no unused Azure NVMe Direct Disk devices were found'
    }
    if (Get-StoragePool -FriendlyName 'BaldNvmePool' -ErrorAction SilentlyContinue) {
        throw 'BaldNvmePool exists without a BALD_BENCH volume; inspect Storage Spaces before retrying'
    }

    Write-Host "creating a temporary striped volume from $($raw.Count) Azure NVMe devices"
    $pool = New-StoragePool -FriendlyName 'BaldNvmePool' `
        -StorageSubsystemFriendlyName 'Windows Storage*' `
        -PhysicalDisks $raw -ResiliencySettingNameDefault Simple
    $virtual = New-VirtualDisk -FriendlyName 'BaldNvmeTemporary' `
        -StoragePoolUniqueId $pool.UniqueId -NumberOfColumns $raw.Count `
        -PhysicalDiskRedundancy 0 -ResiliencySettingName Simple -UseMaximumSize
    $disk = $virtual | Get-Disk
    $disk | Initialize-Disk -PartitionStyle GPT
    $partition = New-Partition -DiskNumber $disk.Number -AssignDriveLetter -UseMaximumSize
    [void]($partition | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'BALD_BENCH' `
        -Confirm:$false -Force)
    $volume = Find-BenchmarkVolume
    if (-not $volume) {
        throw 'NVMe volume was created but could not be resolved by label'
    }
    return $volume
}

Write-Step 'checking the Visual Studio image'
if (-not (Get-Command git.exe -ErrorAction SilentlyContinue)) {
    throw 'git.exe is unavailable; use the Visual Studio 2022 Community Azure image'
}
if ([bool]$GitUserName -xor [bool]$GitUserEmail) {
    throw '-GitUserName and -GitUserEmail must be supplied together'
}
if ($GitUserName) {
    Invoke-Native -File git.exe -Arguments @(
        '-C', $repoRoot, 'config', 'user.name', $GitUserName)
    Invoke-Native -File git.exe -Arguments @(
        '-C', $repoRoot, 'config', 'user.email', $GitUserEmail)
}
$envScript = Join-Path $repoRoot 'scripts\windows-env.ps1'

Write-Step "installing LLVM-MinGW $llvmMingwVersion"
$llvmArchiveName = "llvm-mingw-$llvmMingwVersion-ucrt-x86_64.zip"
$llvmArchive = Join-Path $downloadRoot $llvmArchiveName
$llvmRoot = Join-Path $ToolRoot "llvm-mingw-$llvmMingwVersion-ucrt-x86_64"
Get-VerifiedDownload `
    -Url "https://github.com/mstorsjo/llvm-mingw/releases/download/$llvmMingwVersion/$llvmArchiveName" `
    -Destination $llvmArchive -Sha256 $llvmMingwSha256
Install-ZipTool -Archive $llvmArchive -InstallRoot $llvmRoot `
    -ArchiveRoot "llvm-mingw-$llvmMingwVersion-ucrt-x86_64" -ExpectedFile 'bin\clang.exe'

Write-Step "installing native LLVM $nativeLlvmVersion"
$nativeLlvmRoot = Join-Path $ToolRoot "llvm-$nativeLlvmVersion"
$nativeClang = Join-Path $nativeLlvmRoot 'bin\clang.exe'
if (-not (Test-Path -LiteralPath $nativeClang -PathType Leaf)) {
    $nativeLlvmInstallerName = "LLVM-$nativeLlvmVersion-win64.exe"
    $nativeLlvmInstaller = Join-Path $downloadRoot $nativeLlvmInstallerName
    Get-VerifiedDownload `
        -Url "https://github.com/llvm/llvm-project/releases/download/llvmorg-$nativeLlvmVersion/$nativeLlvmInstallerName" `
        -Destination $nativeLlvmInstaller -Sha256 $nativeLlvmSha256
    $install = Start-Process -FilePath $nativeLlvmInstaller -Wait -PassThru `
        -ArgumentList @('/S', "/D=$nativeLlvmRoot")
    if ($install.ExitCode -ne 0) {
        throw "native LLVM installer failed with exit code $($install.ExitCode)"
    }
    if (-not (Test-Path -LiteralPath $nativeClang -PathType Leaf)) {
        throw "native LLVM installer did not create $nativeClang"
    }
}

Write-Step "installing uv $uvVersion"
$uvArchiveName = 'uv-x86_64-pc-windows-msvc.zip'
$uvArchive = Join-Path $downloadRoot "uv-$uvVersion-x86_64-pc-windows-msvc.zip"
$uvRoot = Join-Path $ToolRoot "uv-$uvVersion"
Get-VerifiedDownload `
    -Url "https://github.com/astral-sh/uv/releases/download/$uvVersion/$uvArchiveName" `
    -Destination $uvArchive -Sha256 $uvSha256
Install-ZipTool -Archive $uvArchive -InstallRoot $uvRoot -ArchiveRoot '' -ExpectedFile 'uv.exe'

Write-Step "installing RAD Linker $radVersion"
$radRoot = Join-Path $ToolRoot "radlink-$radVersion"
[void](New-Item -ItemType Directory -Force -Path $radRoot)
Get-VerifiedDownload `
    -Url "https://github.com/EpicGames/raddebugger/releases/download/v$radVersion/radlink.exe" `
    -Destination (Join-Path $radRoot 'radlink.exe') -Sha256 $radSha256

Write-Step 'installing rustup and pinned Rust toolchains'
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$rustup = Join-Path $cargoBin 'rustup.exe'
if (-not (Test-Path -LiteralPath $rustup -PathType Leaf)) {
    $rustupUrl = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe'
    $hashResponse = Invoke-WebRequest -UseBasicParsing -Uri "$rustupUrl.sha256"
    $rustupSha256 = ([string]$hashResponse.Content -split '\s+')[0]
    if ($rustupSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'could not parse rustup-init SHA-256'
    }
    $rustupInstaller = Join-Path $downloadRoot 'rustup-init.exe'
    Get-VerifiedDownload -Url $rustupUrl -Destination $rustupInstaller -Sha256 $rustupSha256
    Invoke-Native -File $rustupInstaller -Arguments @('-y', '--profile', 'minimal',
        '--default-toolchain', 'none')
}

foreach ($pair in @{
    BALD_WINDOWS_TOOLS = $ToolRoot
    BALD_LLVM_MINGW = $llvmRoot
    BALD_NATIVE_LLVM = $nativeLlvmRoot
    BALD_UV = $uvRoot
    BALD_RADLINK = $radRoot
}.GetEnumerator()) {
    [Environment]::SetEnvironmentVariable($pair.Key, $pair.Value, 'User')
}
# Older revisions exposed LLVM-MinGW globally. Keep that cross toolchain
# isolated so native tests cannot accidentally consume its CRT or binutils.
Repair-UserPath (Join-Path $llvmRoot 'bin')
foreach ($path in @((Join-Path $nativeLlvmRoot 'bin'), $uvRoot, $radRoot, $cargoBin)) {
    Add-UserPathEntry $path
}

# Import MSVC's INCLUDE/LIB/PATH variables as well as the portable tools above.
. $envScript -Quiet
Invoke-Native -File $rustup -Arguments @('toolchain', 'install', $rustToolchain,
    '--profile', 'minimal', '--component', 'clippy', '--component', 'rustfmt')
Invoke-Native -File $rustup -Arguments @('default', $rustToolchain)
Invoke-Native -File $rustup -Arguments @('toolchain', 'install', $gnullvmToolchain,
    '--profile', 'minimal')

$requiredTools = @('cl.exe', 'link.exe', 'clang.exe', 'lld-link.exe',
    'llvm-readobj.exe', 'llvm-dlltool.exe', 'llvm-lib.exe', 'radlink.exe',
    'rustc.exe', 'cargo.exe', 'uv.exe')
foreach ($tool in $requiredTools) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "required Windows development tool is unavailable: $tool"
    }
}

Write-Step 'preparing benchmark storage'
$volume = Find-BenchmarkVolume
if (-not $volume -and $InitializeAzureNvme) {
    $volume = Initialize-AzureBenchmarkVolume
}
if ($volume) {
    $benchRoot = "$($volume.DriveLetter):\bald-bench"
} else {
    $benchRoot = Join-Path $env:LOCALAPPDATA 'bald-bench'
    $rawNvme = @(Get-PhysicalDisk -CanPool $true -ErrorAction SilentlyContinue | Where-Object {
        $_.FriendlyName -like '*NVMe Direct Disk*'
    })
    if ($rawNvme.Count -gt 0) {
        Write-Warning "$($rawNvme.Count) unused Azure NVMe devices found; rerun elevated with -InitializeAzureNvme"
    }
}
[void](New-Item -ItemType Directory -Force -Path $benchRoot)
[Environment]::SetEnvironmentVariable('BALD_BENCH_ROOT', $benchRoot, 'User')
$env:BALD_BENCH_ROOT = $benchRoot
Write-Host "generated benchmark data will use $benchRoot"

if ($ExcludeBenchmarkFromDefender) {
    if (-not (Test-Administrator)) {
        throw '-ExcludeBenchmarkFromDefender requires an elevated PowerShell session'
    }
    if (-not (Get-Command Add-MpPreference -ErrorAction SilentlyContinue)) {
        throw 'Microsoft Defender preference commands are unavailable on this image'
    }
    $exclusions = @((Get-MpPreference).ExclusionPath)
    if (-not ($exclusions | Where-Object {
        $_ -and $_.TrimEnd('\').Equals(
            $benchRoot.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)
    })) {
        Add-MpPreference -ExclusionPath $benchRoot
    }
    [Environment]::SetEnvironmentVariable(
        'BALD_DEFENDER_EXCLUSION', $benchRoot, 'User')
    $env:BALD_DEFENDER_EXCLUSION = $benchRoot
    Write-Warning "Defender now excludes generated benchmark data at $benchRoot"
}

# Reports and preserved executables must not live on Azure's ephemeral NVMe.
$resultRoot = Join-Path $env:USERPROFILE 'bald-results'
[void](New-Item -ItemType Directory -Force -Path $resultRoot)
[Environment]::SetEnvironmentVariable('BALD_BENCH_RESULTS', $resultRoot, 'User')
$env:BALD_BENCH_RESULTS = $resultRoot

if (-not $SkipPowerPlan) {
    Write-Step 'selecting the Windows high-performance power plan'
    & powercfg.exe /setactive SCHEME_MIN
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'could not select the high-performance power plan; rerun elevated or set it manually'
    }
}

if ($GrantLargePagePrivilege) {
    Write-Step 'granting the current user permission to lock large pages'
    Grant-CurrentUserLargePagePrivilege
    Write-Warning 'large-page privilege takes effect after sign-out/restart; RAD large pages remain opt-in'
}

Write-Step 'installing the pinned Python runtime and fetching Rust dependencies'
Push-Location $repoRoot
try {
    Invoke-Native -File (Join-Path $uvRoot 'uv.exe') -Arguments @('python', 'install')
    Invoke-Native -File (Join-Path $cargoBin 'cargo.exe') -Arguments @('fetch', '--locked')

    if (-not $SkipBuild) {
        Write-Step 'building release Bald'
        Invoke-Native -File (Join-Path $cargoBin 'cargo.exe') `
            -Arguments @('build', '--release', '--locked', '-p', 'bald')

        $releaseBald = Join-Path $repoRoot 'target\release\bald.exe'
        $configuredBaseline = [Environment]::GetEnvironmentVariable(
            'BALD_BASELINE', 'User')
        if ($ResetBaseline -or -not $configuredBaseline -or
            -not (Test-Path -LiteralPath $configuredBaseline -PathType Leaf)) {
            Write-Step 'preserving the pre-edit Bald benchmark baseline'
            $commit = (& git.exe -C $repoRoot rev-parse HEAD).Trim()
            if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') {
                throw 'could not identify the baseline Git commit'
            }
            $dirty = @(& git.exe -C $repoRoot status --porcelain --untracked-files=no)
            if ($LASTEXITCODE -ne 0) {
                throw 'could not inspect the baseline worktree'
            }
            if ($dirty.Count -ne 0) {
                throw 'refusing to create a baseline from a modified worktree; commit or stash tracked changes first'
            }
            $baselineRoot = Join-Path $ToolRoot 'baselines'
            [void](New-Item -ItemType Directory -Force -Path $baselineRoot)
            $baseline = Join-Path $baselineRoot "bald-$($commit.Substring(0, 12)).exe"
            if (-not (Test-Path -LiteralPath $baseline -PathType Leaf)) {
                Copy-Item -LiteralPath $releaseBald -Destination $baseline
            }
            $metadata = [ordered]@{
                schema = 1
                commit = $commit
                executable = $baseline
                sha256 = (Get-FileHash -LiteralPath $baseline -Algorithm SHA256).Hash.ToLowerInvariant()
                rust_toolchain = $rustToolchain
                profile = 'release'
                pgo = $false
                created_utc = [DateTime]::UtcNow.ToString('o')
            }
            $metadata | ConvertTo-Json | Set-Content -LiteralPath "$baseline.json" `
                -Encoding UTF8
            [Environment]::SetEnvironmentVariable('BALD_BASELINE', $baseline, 'User')
            [Environment]::SetEnvironmentVariable('BALD_BASELINE_COMMIT', $commit, 'User')
            $env:BALD_BASELINE = $baseline
            $env:BALD_BASELINE_COMMIT = $commit
        } else {
            $env:BALD_BASELINE = [IO.Path]::GetFullPath($configuredBaseline)
            $env:BALD_BASELINE_COMMIT = [Environment]::GetEnvironmentVariable(
                'BALD_BASELINE_COMMIT', 'User')
            Write-Host "keeping existing benchmark baseline $env:BALD_BASELINE"
        }

        if (-not $SkipMainBuild) {
            $configuredMain = [Environment]::GetEnvironmentVariable('BALD_MAIN', 'User')
            if ($ResetBaseline -or -not $configuredMain -or
                -not (Test-Path -LiteralPath $configuredMain -PathType Leaf)) {
                Write-Step 'building an immutable origin/main reference'
                Invoke-Native -File git.exe -Arguments @(
                    '-C', $repoRoot, 'fetch', '--no-tags', 'origin', 'main')
                $mainCommit = (& git.exe -C $repoRoot rev-parse 'origin/main^{commit}').Trim()
                if ($LASTEXITCODE -ne 0 -or $mainCommit -notmatch '^[0-9a-f]{40}$') {
                    throw 'could not identify the origin/main commit'
                }
                $mainRoot = Join-Path $ToolRoot 'baselines'
                [void](New-Item -ItemType Directory -Force -Path $mainRoot)
                $mainBald = Join-Path $mainRoot `
                    "bald-main-$($mainCommit.Substring(0, 12)).exe"
                if (-not (Test-Path -LiteralPath $mainBald -PathType Leaf)) {
                    $shortMain = $mainCommit.Substring(0, 12)
                    $mainWorktree = Join-Path $benchRoot "bald-main-source-$shortMain"
                    $mainTarget = Join-Path $benchRoot "bald-main-target-$shortMain"
                    Invoke-Native -File git.exe -Arguments @(
                        '-C', $repoRoot, 'worktree', 'prune')
                    if (Test-Path -LiteralPath $mainWorktree) {
                        throw "stale main worktree exists at $mainWorktree; inspect it before retrying"
                    }
                    Invoke-Native -File git.exe -Arguments @(
                        '-C', $repoRoot, 'worktree', 'add', '--detach',
                        $mainWorktree, $mainCommit)
                    try {
                        Push-Location $mainWorktree
                        try {
                            Invoke-Native -File (Join-Path $cargoBin 'cargo.exe') `
                                -Arguments @('build', '--release', '--locked', '-p',
                                    'bald', '--target-dir', $mainTarget)
                            Copy-Item -LiteralPath (Join-Path $mainTarget 'release\bald.exe') `
                                -Destination $mainBald
                        } finally {
                            Pop-Location
                        }
                    } finally {
                        Invoke-Native -File git.exe -Arguments @(
                            '-C', $repoRoot, 'worktree', 'remove', '--force', $mainWorktree)
                    }
                }
                $mainMetadata = [ordered]@{
                    schema = 1
                    commit = $mainCommit
                    ref = 'origin/main'
                    executable = $mainBald
                    sha256 = (Get-FileHash -LiteralPath $mainBald -Algorithm SHA256).Hash.ToLowerInvariant()
                    rust_toolchain = $rustToolchain
                    profile = 'release'
                    pgo = $false
                    created_utc = [DateTime]::UtcNow.ToString('o')
                }
                $mainMetadata | ConvertTo-Json | Set-Content `
                    -LiteralPath "$mainBald.json" -Encoding UTF8
                [Environment]::SetEnvironmentVariable('BALD_MAIN', $mainBald, 'User')
                [Environment]::SetEnvironmentVariable(
                    'BALD_MAIN_COMMIT', $mainCommit, 'User')
                $env:BALD_MAIN = $mainBald
                $env:BALD_MAIN_COMMIT = $mainCommit
            } else {
                $env:BALD_MAIN = [IO.Path]::GetFullPath($configuredMain)
                $env:BALD_MAIN_COMMIT = [Environment]::GetEnvironmentVariable(
                    'BALD_MAIN_COMMIT', 'User')
                Write-Host "keeping existing origin/main reference $env:BALD_MAIN"
            }
        }
    }

    if (-not $SkipTests) {
        Write-Step 'running native Windows PE validation'
        $peTests = @('pe', 'pe_archives_comdat', 'pe_arm64', 'pe_core_runtime',
            'pe_exports', 'pe_imports', 'pe_options_debug', 'pe_runtime')
        $testArguments = @('test', '--profile', 'ci-test', '--locked', '-p', 'bald')
        foreach ($test in $peTests) {
            $testArguments += @('--test', $test)
        }
        $testArguments += @('--', '--nocapture')
        Invoke-Native -File (Join-Path $cargoBin 'cargo.exe') -Arguments $testArguments

        Write-Step 'running the real gnullvm Rust standard-library link'
        $oldToolchain = $env:RUSTUP_TOOLCHAIN
        $oldPath = $env:PATH
        try {
            $env:RUSTUP_TOOLCHAIN = $gnullvmToolchain
            $env:PATH = "$(Join-Path $llvmRoot 'bin');$oldPath"
            Invoke-Native -File (Join-Path $cargoBin 'cargo.exe') -Arguments @(
                'test', '--profile', 'ci-test', '--locked', '-p', 'bald',
                '--test', 'pe_runtime', 'rust_gnullvm_standard_library_program_links_and_runs',
                '--', '--exact', '--nocapture')
        } finally {
            $env:RUSTUP_TOOLCHAIN = $oldToolchain
            $env:PATH = $oldPath
        }

        if (-not $SkipBuild) {
            Write-Step 'smoke-testing fresh native PE links'
            & (Join-Path $repoRoot 'scripts\bench-pe.ps1') `
                -Objects 32 -Runs 2 -Warmups 1
            if (-not $?) {
                throw 'native PE benchmark smoke test failed'
            }
        }
    }
} finally {
    Pop-Location
}

Write-Step 'host ready'
$processors = @(Get-CimInstance Win32_Processor)
$cores = ($processors | Measure-Object -Property NumberOfCores -Sum).Sum
$logical = ($processors | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
Write-Host "CPU: $cores physical cores, $logical logical processors"
Write-Host "repository: $repoRoot"
Write-Host "tools:      $ToolRoot"
Write-Host "bench data: $benchRoot (temporary generated workloads)"
Write-Host "results:    $resultRoot (persistent OS disk)"
if ($env:BALD_BASELINE) {
    Write-Host "baseline:   $env:BALD_BASELINE"
}
if ($env:BALD_MAIN) {
    Write-Host "main:       $env:BALD_MAIN"
}
Write-Host "`nFor each new PowerShell session:"
Write-Host "  cd '$repoRoot'"
Write-Host '  . .\scripts\windows-env.ps1'
Write-Host '  cargo build --release --locked -p bald'
Write-Host '  .\scripts\bench-pe.ps1 -Objects 2000 -Runs 200'

$gitName = & git.exe -C $repoRoot config --get user.name 2>$null
if ($LASTEXITCODE -ne 0) { $gitName = $null }
$gitEmail = & git.exe -C $repoRoot config --get user.email 2>$null
if ($LASTEXITCODE -ne 0) { $gitEmail = $null }
if (-not $gitName -or -not $gitEmail) {
    Write-Warning 'configure Git identity or rerun with -GitUserName and -GitUserEmail before the first commit'
}
$originUrl = & git.exe -C $repoRoot remote get-url origin 2>$null
if ($LASTEXITCODE -eq 0 -and $originUrl -match '^https://') {
    Write-Host 'The first push may open Git Credential Manager for interactive GitHub sign-in.'
}
