"""Paths and per-architecture toolchain settings for the relocation grid.

Every path can be overridden from the environment; see README.md.
"""

import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

BALD = os.environ.get("BALD", os.path.join(REPO, "target", "debug", "bald"))
LLD = os.environ.get(
    "RELOC_GRID_LLD",
    os.path.expanduser(
        "~/.rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/"
        "x86_64-unknown-linux-gnu/bin/rust-lld"
    ),
)
WORK = os.environ.get(
    "RELOC_GRID_WORK", os.path.join(os.environ.get("TMPDIR", "/tmp"), "reloc-grid")
)
# Root of an extracted binutils (usr/bin/<triple>-ld, usr/lib/x86_64-linux-gnu).
# fetch-binutils.sh fills $RELOC_GRID_WORK/binutils-2.44; it is used when
# present. RELOC_GRID_BINUTILS=system forces the host's binutils.
_DEFAULT_BINUTILS = os.path.join(WORK, "binutils-2.44")
BINUTILS = os.environ.get("RELOC_GRID_BINUTILS") or (
    _DEFAULT_BINUTILS if os.path.isdir(_DEFAULT_BINUTILS) else "system"
)


LLVM_MC = os.environ.get("RELOC_GRID_LLVM_MC", shutil.which("llvm-mc") or "llvm-mc")


class Arch:
    def __init__(self, name, triple, ldso, sysroot, runner, cflags, emul):
        self.name = name
        self.triple = triple
        self.ldso = ldso  # PT_INTERP path as seen by the program
        self.sysroot = sysroot  # QEMU_LD_PREFIX, or None for the host
        self.runner = runner  # e.g. ["qemu-aarch64-static"]
        self.cflags = cflags
        self.emul = emul

    def tool(self, name):
        if self.name == "x86_64" and name in ("as", "ld", "readelf", "objdump"):
            return name
        return f"{self.triple}-{name}"

    @property
    def gas(self):
        override = os.environ.get(f"RELOC_GRID_AS_{self.name.upper()}")
        if override:
            return override.split()
        ref = self.gnu_ld_path().rsplit("-ld", 1)[0] + "-as"
        if BINUTILS != "system" and os.environ.get("RELOC_GRID_REF_AS") == "1" and os.path.exists(ref):
            return [ref]
        return [shutil.which(self.tool("as")) or self.tool("as")]

    def llvm_mc(self):
        extra = ["-mattr=+m,+a,+f,+d,+c,+relax"] if self.name == "riscv64" else []
        return [LLVM_MC, f"-triple={self.triple}", "-filetype=obj", *extra]

    def gnu_ld_path(self):
        override = os.environ.get(f"RELOC_GRID_GNU_LD_{self.name.upper()}")
        if override:
            return override
        if BINUTILS != "system":
            return os.path.join(BINUTILS, "usr", "bin", f"{self.triple}-ld")
        return shutil.which(self.tool("ld")) or self.tool("ld")

    def gnu_env(self):
        if BINUTILS != "system":
            return {"LD_LIBRARY_PATH": os.path.join(BINUTILS, "usr", "lib", "x86_64-linux-gnu")}
        return {}

    @property
    def libdir(self):
        if self.sysroot:
            return os.path.join(self.sysroot, "lib")
        return "/lib/x86_64-linux-gnu"

    @property
    def libc(self):
        return os.path.join(self.libdir, "libc.so.6")

    @property
    def ldso_file(self):
        if self.sysroot:
            return os.path.join(self.sysroot, "lib", os.path.basename(self.ldso))
        return self.ldso

    def run_env(self):
        return {"QEMU_LD_PREFIX": self.sysroot} if self.sysroot else {}


ARCHES = {
    "x86_64": Arch("x86_64", "x86_64-linux-gnu", "/lib64/ld-linux-x86-64.so.2", None, [],
                   ["-fcf-protection=none"], "elf_x86_64"),
    "aarch64": Arch("aarch64", "aarch64-linux-gnu", "/lib/ld-linux-aarch64.so.1",
                    os.environ.get("RELOC_GRID_SYSROOT_AARCH64", "/usr/aarch64-linux-gnu"),
                    ["qemu-aarch64-static"], ["-mbranch-protection=none"], "aarch64linux"),
    "riscv64": Arch("riscv64", "riscv64-linux-gnu", "/lib/ld-linux-riscv64-lp64d.so.1",
                    os.environ.get("RELOC_GRID_SYSROOT_RISCV64", "/usr/riscv64-linux-gnu"),
                    ["qemu-riscv64-static"], ["-mno-relax"], "elf64lriscv"),
}
