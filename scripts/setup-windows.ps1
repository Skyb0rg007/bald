# Bootstrap a native Windows Bald development and PE-linker benchmark host.
# This file can be transferred and run on a bare Windows Server 2025 machine:
# it installs the host prerequisites, clones Bald, and delegates to the copy in
# the checkout. Safe to rerun. The optional Azure NVMe step formats only unused
# physical devices whose Azure model name contains "NVMe Direct Disk".

[CmdletBinding()]
param(
    [string]$RepositoryRoot = '',
    [string]$RepositoryUrl = 'https://github.com/kevinheavey/bald.git',
    [string]$Branch = 'main',
    [string]$ToolRoot = 'C:\bald-tools',
    [string]$BenchmarkRoot = '',
    [string]$GitUserName = '',
    [string]$GitUserEmail = '',
    [string]$SshPublicKey = '',
    [switch]$SkipHostBootstrap,
    [switch]$SkipSsh,
    [switch]$InitializeAzureNvme,
    [switch]$ExcludeBenchmarkFromDefender,
    [switch]$GrantLargePagePrivilege, # now the default; kept for existing command lines
    [switch]$SkipLargePagePrivilege,
    [switch]$ResetBaseline,
    [switch]$SkipMainBuild,
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$SkipLtoSdk,
    [switch]$SkipTestLlvm,
    [switch]$SkipMsys2,
    [switch]$SkipPowerPlan
)

$script:ForwardedSetupParameters = @{}
foreach ($key in $PSBoundParameters.Keys) {
    $script:ForwardedSetupParameters[$key] = $PSBoundParameters[$key]
}

$ErrorActionPreference = 'Stop'
# Windows PowerShell's progress display slows Invoke-WebRequest about 90-fold.
$ProgressPreference = 'SilentlyContinue'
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
$msys2Version = '20260611'
$msys2Sha256 = 'c105946e64e08f099ac0e4647461ce762b95333ad211777666476a9a41451d65'
$rustToolchain = '1.97.1'
$gnullvmToolchain = '1.97.1-x86_64-pc-windows-gnullvm'
$gitVersion = '2.55.0.5'
$gitReleaseTag = 'v2.55.0.windows.5'
$gitSha256 = 'd065a4e23c3d9a6b5073d609b5be0830227ec3ca053c083ba385061ddfaf94c6'
$vsBuildToolsUrl = 'https://aka.ms/vs/18/stable/vs_buildtools.exe'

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
        # Expand-Archive takes about 20 times as long as the inbox bsdtar.
        Invoke-Native -File (Join-Path $env:SystemRoot 'System32\tar.exe') `
            -Arguments @('-xf', $Archive, '-C', $stage)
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

function Get-VisualStudioCppInstallation {
    $programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
    $vswhere = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        return $null
    }
    # -latest returns one installation; let vswhere finish before reading
    # its exit code (Select-Object -First can terminate it early on PS 5.1).
    $installation = (& $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath)
    if ($LASTEXITCODE -ne 0 -or -not $installation) {
        return $null
    }
    return [string]$installation
}

function Install-GitForWindows {
    $existing = Get-Command git.exe -ErrorAction SilentlyContinue
    if ($existing) {
        return $existing.Source
    }

    $installerName = "Git-$gitVersion-64-bit.exe"
    $installer = Join-Path $downloadRoot $installerName
    Get-VerifiedDownload `
        -Url "https://github.com/git-for-windows/git/releases/download/$gitReleaseTag/$installerName" `
        -Destination $installer -Sha256 $gitSha256
    $install = Start-Process -FilePath $installer -Wait -PassThru -ArgumentList @(
        '/VERYSILENT', '/NORESTART', '/SUPPRESSMSGBOXES', '/SP-')
    if ($install.ExitCode -ne 0) {
        throw "Git for Windows installer failed with exit code $($install.ExitCode)"
    }

    $gitBin = Join-Path $env:ProgramFiles 'Git\cmd'
    $git = Join-Path $gitBin 'git.exe'
    if (-not (Test-Path -LiteralPath $git -PathType Leaf)) {
        throw "Git for Windows installer did not create $git"
    }
    Add-UserPathEntry $gitBin
    return $git
}

function Install-VisualStudioBuildTools {
    # ATL serves LLVM's DIA-based PDB support in the Clang and LLD workloads.
    $atl = 'Microsoft.VisualStudio.Component.VC.ATL'
    $existing = Get-VisualStudioCppInstallation
    if ($existing) {
        Write-Host "using installed Visual Studio C++ tools at $existing"
        $programFilesX86 = [Environment]::GetFolderPath('ProgramFilesX86')
        $installer = Join-Path $programFilesX86 'Microsoft Visual Studio\Installer'
        $withAtl = @(& (Join-Path $installer 'vswhere.exe') -products * -requires $atl -property installationPath)
        if ($withAtl -notcontains $existing) {
            Write-Host "adding $atl"
            $modify = Start-Process -FilePath (Join-Path $installer 'setup.exe') -Wait -PassThru -ArgumentList @(
                'modify', '--installPath', "`"$existing`"", '--add', $atl, '--quiet', '--norestart')
            if ($modify.ExitCode -notin @(0, 3010)) {
                throw "Visual Studio installer failed to add $atl with exit code $($modify.ExitCode)"
            }
        }
        return
    }

    $bootstrapper = Join-Path $downloadRoot 'vs-buildtools-2026.exe'
    Write-Host "downloading $vsBuildToolsUrl"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $vsBuildToolsUrl -OutFile $bootstrapper
    } catch {
        Remove-Item -LiteralPath $bootstrapper -Force -ErrorAction SilentlyContinue
        throw
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $bootstrapper
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $signature.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
        Remove-Item -LiteralPath $bootstrapper -Force
        throw "Visual Studio bootstrapper has an invalid Microsoft signature: $($signature.Status)"
    }

    $install = Start-Process -FilePath $bootstrapper -Wait -PassThru -ArgumentList @(
        '--quiet', '--wait', '--norestart',
        '--installPath', 'C:\BuildTools',
        '--add', 'Microsoft.VisualStudio.Workload.VCTools',
        '--add', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
        '--add', 'Microsoft.VisualStudio.Component.Windows11SDK.26100',
        '--add', $atl,
        '--addProductLang', 'en-US')
    if ($install.ExitCode -notin @(0, 3010)) {
        throw "Visual Studio Build Tools installer failed with exit code $($install.ExitCode)"
    }
    if (-not (Get-VisualStudioCppInstallation)) {
        throw 'Visual Studio Build Tools installation completed without the C++ x64 tools'
    }
    if ($install.ExitCode -eq 3010) {
        Write-Warning 'Visual Studio Build Tools requested a restart; restart before collecting final measurements'
    }
}

function Enable-WindowsSsh {
    $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' |
        Select-Object -First 1
    if (-not $capability) {
        throw 'this Windows installation does not expose the OpenSSH Server capability'
    }
    if ($capability.State -ne 'Installed') {
        $result = Add-WindowsCapability -Online -Name $capability.Name
        if ($result.RestartNeeded) {
            Write-Warning 'OpenSSH Server requested a restart'
        }
    }

    Set-Service -Name sshd -StartupType Automatic
    $firewallRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' `
        -ErrorAction SilentlyContinue
    if ($firewallRule) {
        $firewallRule | Enable-NetFirewallRule
    } else {
        [void](New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' `
            -DisplayName 'OpenSSH Server (sshd)' -Enabled True `
            -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22)
    }

    $openSshRegistry = 'HKLM:\SOFTWARE\OpenSSH'
    [void](New-Item -Path $openSshRegistry -Force)
    [void](New-ItemProperty -Path $openSshRegistry -Name DefaultShell `
        -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -PropertyType String -Force)

    if ($SshPublicKey) {
        if ($SshPublicKey -match '[\r\n]' -or $SshPublicKey -notmatch `
            '^(ssh-(rsa|ed25519)|ecdsa-sha2-nistp|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s') {
            throw '-SshPublicKey is not a recognized one-line OpenSSH public key'
        }
        $sshRoot = Join-Path $env:ProgramData 'ssh'
        [void](New-Item -ItemType Directory -Force -Path $sshRoot)
        $authorizedKeys = Join-Path $sshRoot 'administrators_authorized_keys'
        Set-Content -LiteralPath $authorizedKeys -Value $SshPublicKey.Trim() -Encoding ASCII
        Invoke-Native -File icacls.exe -Arguments @(
            $authorizedKeys, '/inheritance:r',
            '/grant', '*S-1-5-18:F',
            '/grant', '*S-1-5-32-544:F')

        $configPath = Join-Path $sshRoot 'sshd_config'
        if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
            $defaultConfig = Join-Path $env:WINDIR 'System32\OpenSSH\sshd_config_default'
            if (Test-Path -LiteralPath $defaultConfig -PathType Leaf) {
                Copy-Item -LiteralPath $defaultConfig -Destination $configPath
            }
        }
        if (Test-Path -LiteralPath $configPath -PathType Leaf) {
            $config = Get-Content -LiteralPath $configPath -Raw
            if ($config -match '(?m)^\s*#?\s*PasswordAuthentication\s+\S+\s*$') {
                $config = $config -replace `
                    '(?m)^\s*#?\s*PasswordAuthentication\s+\S+\s*$', `
                    'PasswordAuthentication no'
            } else {
                $config = "PasswordAuthentication no`r`n$config"
            }
            Set-Content -LiteralPath $configPath -Value $config -Encoding ASCII
        }
    } else {
        Write-Warning 'SSH password authentication remains enabled; rerun with -SshPublicKey to install a key and disable it'
    }

    if ((Get-Service -Name sshd).Status -eq 'Running') {
        Restart-Service -Name sshd
    } else {
        Start-Service -Name sshd
    }
}

function Resolve-RepositoryRoot {
    $scriptCheckout = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    if ($RepositoryRoot) {
        return [IO.Path]::GetFullPath($RepositoryRoot)
    }
    if (Test-Path -LiteralPath (Join-Path $scriptCheckout '.git')) {
        return $scriptCheckout
    }
    return 'C:\src\bald'
}

function Invoke-ClonedSetup {
    param([Parameter(Mandatory)] [string]$Checkout)

    $clonedSetup = Join-Path $Checkout 'scripts\setup-windows.ps1'
    if (-not (Test-Path -LiteralPath $clonedSetup -PathType Leaf)) {
        throw "cloned repository does not contain $clonedSetup"
    }
    & $clonedSetup @script:ForwardedSetupParameters
    if (-not $?) {
        throw 'setup in the cloned repository failed'
    }
}

if ([bool]$GitUserName -xor [bool]$GitUserEmail) {
    throw '-GitUserName and -GitUserEmail must be supplied together'
}

if (-not $SkipHostBootstrap) {
    if (-not (Test-Administrator)) {
        throw 'host bootstrap requires an elevated PowerShell session; use -SkipHostBootstrap only after Git and Visual Studio C++ tools are installed'
    }
    if (-not $SkipSsh) {
        Write-Step 'enabling the Windows OpenSSH server'
        Enable-WindowsSsh
    }

    Write-Step "installing Git for Windows $gitVersion when absent"
    $git = Install-GitForWindows

    Write-Step 'installing Visual Studio 2026 C++ Build Tools when absent'
    Install-VisualStudioBuildTools
} else {
    $gitCommand = Get-Command git.exe -ErrorAction SilentlyContinue
    if (-not $gitCommand) {
        throw 'git.exe is unavailable and -SkipHostBootstrap was specified'
    }
    $git = $gitCommand.Source
    if (-not (Get-VisualStudioCppInstallation)) {
        throw 'Visual Studio C++ x64 tools are unavailable and -SkipHostBootstrap was specified'
    }
}

$repoRoot = Resolve-RepositoryRoot
if (-not (Test-Path -LiteralPath (Join-Path $repoRoot '.git'))) {
    if (Test-Path -LiteralPath $repoRoot) {
        $contents = @(Get-ChildItem -LiteralPath $repoRoot -Force)
        if ($contents.Count -ne 0) {
            throw "repository destination exists and is not empty: $repoRoot"
        }
    } else {
        $parent = Split-Path -Parent $repoRoot
        [void](New-Item -ItemType Directory -Force -Path $parent)
    }
    Write-Step "cloning $RepositoryUrl branch $Branch"
    Invoke-Native -File $git -Arguments @(
        'clone', '--branch', $Branch, '--single-branch', $RepositoryUrl, $repoRoot)
    Invoke-ClonedSetup -Checkout $repoRoot
    return
}

function Find-BenchmarkVolume {
    # BALD_BENCH is the Azure NVMe stripe below; DATA is a provisioned data
    # disk, such as the D: that cherry-windows creates from an empty disk.
    foreach ($label in 'BALD_BENCH', 'DATA') {
        $volume = Get-Volume -ErrorAction SilentlyContinue |
            Where-Object { $_.FileSystemLabel -eq $label -and $_.DriveLetter } |
            Select-Object -First 1
        if ($volume) {
            return $volume
        }
    }
    return $null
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

Write-Step 'checking the Windows development host'
if ($GitUserName) {
    Invoke-Native -File $git -Arguments @(
        '-C', $repoRoot, 'config', 'user.name', $GitUserName)
    Invoke-Native -File $git -Arguments @(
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

$msys2Root = Join-Path $ToolRoot "msys2-$msys2Version"
if (-not $SkipMsys2) {
    # GCC-built MinGW programs and GNU dlltool import libraries are PE inputs
    # that only a GNU toolchain produces. Packages come from MSYS2's rolling
    # repository; the base system is pinned.
    Write-Step "installing MSYS2 $msys2Version with the MinGW-w64 GCC toolchain"
    $msys2Bash = Join-Path $msys2Root 'usr\bin\bash.exe'
    if (-not (Test-Path -LiteralPath $msys2Bash -PathType Leaf)) {
        $msys2Archive = Join-Path $downloadRoot "msys2-base-x86_64-$msys2Version.sfx.exe"
        Get-VerifiedDownload `
            -Url "https://repo.msys2.org/distrib/x86_64/msys2-base-x86_64-$msys2Version.sfx.exe" `
            -Destination $msys2Archive -Sha256 $msys2Sha256
        $staging = "$msys2Root.partial"
        if (Test-Path -LiteralPath $staging) {
            Remove-Item -LiteralPath $staging -Recurse -Force
        }
        Invoke-Native -File $msys2Archive -Arguments @('-y', "-o$staging")
        Move-Item -LiteralPath (Join-Path $staging 'msys64') -Destination $msys2Root
        Remove-Item -LiteralPath $staging -Recurse -Force
    }
    # The first login shell initializes the package keyring.
    Invoke-Native -File $msys2Bash -Arguments @('-lc',
        'pacman -S --noconfirm --needed mingw-w64-x86_64-gcc mingw-w64-x86_64-binutils')
    [Environment]::SetEnvironmentVariable('BALD_MSYS2', $msys2Root, 'User')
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
    # PS 5.1 returns application/octet-stream responses as byte[], whose
    # string cast is a list of decimal byte values rather than the hash text.
    $hashContent = $hashResponse.Content
    if ($hashContent -is [byte[]]) {
        $hashContent = [Text.Encoding]::ASCII.GetString($hashContent)
    }
    $rustupSha256 = ([string]$hashContent -split '\s+')[0]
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
$volume = $null
if ($BenchmarkRoot) {
    $benchRoot = [IO.Path]::GetFullPath($BenchmarkRoot)
} else {
    $volume = Find-BenchmarkVolume
    if (-not $volume -and $InitializeAzureNvme) {
        $volume = Initialize-AzureBenchmarkVolume
    }
    if ($volume) {
        $benchRoot = "$($volume.DriveLetter):\bald-bench"
    } else {
        $benchRoot = Join-Path $env:LOCALAPPDATA 'bald-bench'
        $rawNvme = @(
            Get-PhysicalDisk -CanPool $true -ErrorAction SilentlyContinue |
                Where-Object { $_.FriendlyName -like '*NVMe Direct Disk*' }
        )
        if ($rawNvme.Count -gt 0) {
            Write-Warning "$($rawNvme.Count) unused Azure NVMe devices found; rerun elevated with -InitializeAzureNvme"
        }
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

# Keep reports and preserved executables separate from disposable benchmark data.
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

# Bald links large applications about 30% faster with large pages (and the
# benchmark comparisons assume them), so development hosts get the right.
if (-not $SkipLargePagePrivilege) {
    if (@(& whoami.exe /priv) -match '^SeLockMemoryPrivilege\s') {
        Write-Host 'large-page privilege already active for this logon'
    } elseif (-not (Test-Administrator)) {
        Write-Warning 'not elevated: large-page privilege not granted; Bald links will be slower'
    } else {
        Write-Step 'granting the current user permission to lock large pages'
        Grant-CurrentUserLargePagePrivilege
        Write-Warning 'large-page privilege takes effect after sign-out/restart; RAD large pages remain opt-in'
    }
}

Write-Step 'installing the pinned Python runtime and fetching Rust dependencies'
Push-Location $repoRoot
try {
    Invoke-Native -File (Join-Path $uvRoot 'uv.exe') -Arguments @('python', 'install')

    if (-not $SkipLtoSdk) {
        # Clang and the LLVM tools for every target Bald's tests assemble
        # for, which the native installer lacks (about 15 minutes, once).
        $toolArguments = @()
        if (-not $SkipTestLlvm) {
            Write-Step "building the all-target test LLVM $nativeLlvmVersion"
            $testLlvmRoot = Join-Path $ToolRoot "test-llvm-$nativeLlvmVersion"
            Invoke-Native -File (Join-Path $uvRoot 'uv.exe') -Arguments @(
                'run', '--managed-python', '--with', 'cmake==3.31.6', '--with', 'ninja==1.11.1.4',
                '--script', 'scripts\build-windows-test-llvm.py', '--directory', $testLlvmRoot,
                '--llvm', $nativeLlvmRoot)
            $toolArguments = @('--tools', (Join-Path $testLlvmRoot 'install'))
        }
        Write-Step "building the PE LTO runtime and helper from LLVM $nativeLlvmVersion"
        $peLtoRoot = Join-Path $ToolRoot "pe-lto-llvm-$nativeLlvmVersion"
        Invoke-Native -File (Join-Path $uvRoot 'uv.exe') -Arguments (@(
            'run', '--managed-python', '--with', 'cmake==3.31.6', '--with', 'ninja==1.11.1.4',
            '--script', 'scripts\build-pe-llvm-sdk.py', '--directory', $peLtoRoot,
            '--llvm', $nativeLlvmRoot) + $toolArguments)
        [Environment]::SetEnvironmentVariable('BALD_PE_LTO_SDK', $peLtoRoot, 'User')
        . $envScript -Quiet
    }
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
                schema = 'bald.windows-baseline'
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
                    schema = 'bald.windows-baseline'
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
