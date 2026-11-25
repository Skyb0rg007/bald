"""Paths and per-machine settings for the PE/COFF relocation grid.

Every path can be overridden from the environment; see README.md.
"""

import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
# Shared code of the ELF grid (helpers only; nothing there is changed).
RELOC_GRID = os.path.join(REPO, "scripts", "reloc-grid")

def pinned_rust_lld():
    """rust-lld of the toolchain rust-toolchain.toml pins (LLD as rustc ships it)."""
    try:
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], cwd=REPO, capture_output=True,
                                 text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "rust-lld"
    return os.path.join(sysroot, "lib", "rustlib", "x86_64-unknown-linux-gnu", "bin", "rust-lld")


BALD = os.environ.get("BALD", os.path.join(REPO, "target", "debug", "bald"))
LLD = os.environ.get("COFF_GRID_LLD") or pinned_rust_lld()
WORK = os.environ.get("COFF_GRID_WORK", os.path.join(os.environ.get("TMPDIR", "/tmp"), "coff-grid"))
LLVM_MC = os.environ.get("COFF_GRID_LLVM_MC", shutil.which("llvm-mc") or "llvm-mc")
DLLTOOL = os.environ.get("COFF_GRID_DLLTOOL", shutil.which("llvm-dlltool") or "llvm-dlltool")
CLANG = os.environ.get("COFF_GRID_CLANG", shutil.which("clang") or "clang")
WINE = os.environ.get("COFF_GRID_WINE", shutil.which("wine") or "wine")


class Machine:
    def __init__(self, name, triple, emul, dlltool_m, gnu_prefix, lld_machine, u, runs,
                 word, default_exe_base, default_dll_base, gnu=True):
        self.name = name
        self.triple = triple  # llvm-mc / clang triple (MSVC environment)
        self.emul = emul  # GNU PE emulation (-m)
        self.dlltool_m = dlltool_m
        self.gnu_prefix = gnu_prefix  # x86_64-w64-mingw32-
        self.lld_machine = lld_machine  # /machine:
        self.u = u  # C symbol prefix ("_" on i386)
        self.runs = runs  # outputs run under wine
        self.word = word
        self.default_exe_base = default_exe_base
        self.default_dll_base = default_dll_base
        self.gnu = gnu  # a GNU ld for this machine (none for ARM64 here)

    @property
    def gnu_ld(self):
        return os.environ.get(f"COFF_GRID_GNU_LD_{self.name.upper()}",
                              shutil.which(self.gnu_prefix + "ld") or self.gnu_prefix + "ld")

    @property
    def gnu_as(self):
        return shutil.which(self.gnu_prefix + "as") or self.gnu_prefix + "as"

    def mc(self):
        return [LLVM_MC, f"--triple={self.triple}", "-filetype=obj"]


MACHINES = {
    "amd64": Machine("amd64", "x86_64-pc-windows-msvc", "i386pep", "i386:x86-64",
                     "x86_64-w64-mingw32-", "x64", "", True, 8, 0x140000000, 0x180000000),
    "i386": Machine("i386", "i686-pc-windows-msvc", "i386pe", "i386", "i686-w64-mingw32-",
                    "x86", "_", True, 4, 0x400000, 0x10000000),
    # Structural checks only (no runner).
    "arm64": Machine("arm64", "aarch64-pc-windows-msvc", "arm64pe", "arm64", "aarch64-w64-mingw32-",
                     "arm64", "", False, 8, 0x140000000, 0x180000000, gnu=False),
}
