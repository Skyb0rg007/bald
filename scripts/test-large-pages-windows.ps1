# Verify native large-page allocation without changing account policy.
# https://learn.microsoft.com/en-us/windows/win32/memory/large-page-support
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Native Windows is required' }
if (-not ('Bald.LargePageProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Bald {
    public static class LargePageProbe {
        [StructLayout(LayoutKind.Sequential)]
        private struct Luid { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Privileges { public uint Count; public Luid Id; public uint Attributes; }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        private static extern UIntPtr GetLargePageMinimum();
        [DllImport("kernel32.dll", SetLastError=true)]
        private static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint flags, uint protect);
        [DllImport("kernel32.dll", SetLastError=true)]
        private static extern bool VirtualFree(IntPtr address, UIntPtr size, uint flags);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", SetLastError=true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern bool LookupPrivilegeValue(string system, string name, out Luid id);
        [DllImport("advapi32.dll", SetLastError=true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll,
            ref Privileges privileges, uint size, IntPtr previous, IntPtr required);

        public static ulong Run() {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken");
            IntPtr memory = IntPtr.Zero;
            try {
                Luid id;
                if (!LookupPrivilegeValue(null, "SeLockMemoryPrivilege", out id))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "LookupPrivilegeValue");
                var privilege = new Privileges { Count = 1, Id = id, Attributes = 2 };
                bool adjusted = AdjustTokenPrivileges(token, false, ref privilege, 0,
                    IntPtr.Zero, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                // Success can still mean ERROR_NOT_ALL_ASSIGNED. Never treat
                // that case as proof that large-page allocations are available.
                if (!adjusted || error != 0)
                    throw new Win32Exception(error, "Enabling SeLockMemoryPrivilege in this login");
                UIntPtr size = GetLargePageMinimum();
                if (size == UIntPtr.Zero) throw new InvalidOperationException("Large pages unsupported");
                // MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, PAGE_READWRITE.
                memory = VirtualAlloc(IntPtr.Zero, size, 0x20003000, 4);
                if (memory == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Allocating a large page");
                Marshal.WriteByte(memory, 0x5a);
                if (Marshal.ReadByte(memory) != 0x5a)
                    throw new InvalidOperationException("Large-page read/write check failed");
                if (!VirtualFree(memory, UIntPtr.Zero, 0x8000))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Releasing a large page");
                memory = IntPtr.Zero;
                return size.ToUInt64();
            } finally {
                if (memory != IntPtr.Zero) VirtualFree(memory, UIntPtr.Zero, 0x8000);
                CloseHandle(token);
            }
        }
    }
}
'@
}

$bytes = [Bald.LargePageProbe]::Run()
@{
    allocation_verified = $true
    allocation_flags = 'MEM_RESERVE|MEM_COMMIT|MEM_LARGE_PAGES'
    allocated_bytes = $bytes
    minimum_large_page_bytes = $bytes
    privilege = 'SeLockMemoryPrivilege'
    utc = [DateTime]::UtcNow.ToString('o')
    probe_sha256 = (Get-FileHash $PSCommandPath).Hash
} | ConvertTo-Json
