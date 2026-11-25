"""Paths and per-architecture toolchain settings for the relocation grid.

Every path can be overridden from the environment; see README.md.
"""

import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

def pinned_rust_lld():
    """rust-lld of the toolchain rust-toolchain.toml pins (LLD as rustc ships it)."""
    try:
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], cwd=REPO, capture_output=True,
                                 text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "rust-lld"
    return os.path.join(sysroot, "lib", "rustlib", "x86_64-unknown-linux-gnu", "bin", "rust-lld")


BALD = os.environ.get("BALD", os.path.join(REPO, "target", "debug", "bald"))
LLD = os.environ.get("RELOC_GRID_LLD") or pinned_rust_lld()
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
# Cross glibc that fetch-binutils.sh extracts for arches the host lacks.
SYSROOTS = os.path.join(WORK, "sysroots")


def find_sysroot(name, triple):
    """RELOC_GRID_SYSROOT_<ARCH>, else the host's /usr/<triple>, else the
    one fetch-binutils.sh extracted. None: no loader or libc to run dynamic
    outputs with (the grid then links them without libc and compares shapes)."""
    env = os.environ.get(f"RELOC_GRID_SYSROOT_{name.upper()}")
    if env:
        return env
    for root in (f"/usr/{triple}", os.path.join(SYSROOTS, "usr", triple)):
        if os.path.exists(os.path.join(root, "lib", "libc.so.6")):
            return root
    return None


class Arch:
    def __init__(self, name, triple, ldso, sysroot, runner, cflags, emul, cc=None, gas=None,
                 libdir=None, mc=None, link_m=False, gas_args=(), link_extra=()):
        self.name = name
        self.triple = triple
        self.ldso = ldso  # PT_INTERP path as seen by the program
        self.sysroot = sysroot  # QEMU_LD_PREFIX, or None for the host
        self.runner = runner  # e.g. ["qemu-aarch64-static"]
        self.cflags = cflags
        self.emul = emul
        # C compiler for start_<arch>.c (default <triple>-gcc), assembler
        # (default <triple>-as, else the fetched 2.44 one), the host's libdir
        # for a non-qemu foreign ABI (i386), llvm-mc triple and options, and
        # whether every link names its emulation with -m.
        self._cc = cc
        self._gas = gas
        self._libdir = libdir
        self.mc = mc or [f"-triple={triple}"]
        # link_extra: options every link of the architecture needs (armeb's --be8).
        self.link_m = (["-m", emul] if link_m else []) + list(link_extra)
        self.gas_args = list(gas_args)

    def tool(self, name):
        if self.name == "x86_64" and name in ("as", "ld", "readelf", "objdump"):
            return name
        return f"{self.triple}-{name}"

    @property
    def cc(self):
        if self._cc:
            return list(self._cc)
        return ["gcc"] if self.name == "x86_64" else [f"{self.triple}-gcc"]

    @property
    def gas(self):
        return self._gas_cmd() + self.gas_args

    def _gas_cmd(self):
        override = os.environ.get(f"RELOC_GRID_AS_{self.name.upper()}")
        if override:
            return override.split()
        ref = self.gnu_ld_path().rsplit("-ld", 1)[0] + "-as"
        if BINUTILS != "system" and os.environ.get("RELOC_GRID_REF_AS") == "1" and os.path.exists(ref):
            return [ref]
        if self._gas:
            return list(self._gas)
        found = shutil.which(self.tool("as"))
        if not found and os.path.exists(ref):
            return [ref]  # no host cross assembler: the fetched 2.44 one
        return [found or self.tool("as")]

    def llvm_mc(self):
        extra = ["-mattr=+m,+a,+f,+d,+c,+relax"] if self.name in ("riscv64", "riscv32") else []
        return [LLVM_MC, *self.mc, "-filetype=obj", *extra]

    @property
    def dynamic(self):
        """Whether dynamic outputs can be linked against libc and run."""
        return bool(self.sysroot or self._libdir or not self.runner)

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
        if self._libdir:
            return self._libdir
        if self.sysroot:
            return os.path.join(self.sysroot, "lib")
        return "/lib/x86_64-linux-gnu"

    @property
    def libc(self):
        return os.path.join(self.libdir, "libc.so.6")

    @property
    def ldso_file(self):
        if self._libdir:
            return os.path.join(self._libdir, os.path.basename(self.ldso))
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
    # Added after the first three: they also pass -m <emulation> to every link.
    "i386": Arch("i386", "i686-linux-gnu", "/lib/ld-linux.so.2", None, [],
                 ["-fcf-protection=none"], "elf_i386", cc=["gcc", "-m32"], gas=["as", "--32"],
                 libdir=os.environ.get("RELOC_GRID_LIBDIR_I386", "/usr/lib/i386-linux-gnu"),
                 mc=["-triple=i686-linux-gnu"], link_m=True),
    "arm": Arch("arm", "arm-linux-gnueabihf", "/lib/ld-linux-armhf.so.3",
                find_sysroot("arm", "arm-linux-gnueabihf"), ["qemu-arm-static"],
                ["-marm", "-march=armv7-a", "-mfloat-abi=hard"], "armelf_linux_eabi",
                cc=["clang", "--target=arm-linux-gnueabihf"],
                mc=["-triple=armv7a-linux-gnueabihf"], link_m=True,
                gas_args=["-march=armv7-a", "-mfloat-abi=hard"]),
    "ppc64le": Arch("ppc64le", "powerpc64le-linux-gnu", "/lib64/ld64.so.2",
                    find_sysroot("ppc64le", "powerpc64le-linux-gnu"),
                    ["qemu-ppc64le-static", "-cpu", "power10"], ["-mcpu=power8"], "elf64lppc",
                    cc=["clang", "--target=powerpc64le-linux-gnu"],
                    mc=["-triple=powerpc64le-linux-gnu", "-mcpu=pwr10"], link_m=True,
                    gas_args=["-mpower10"]),
    # Big-endian ELFv2. The only big-endian glibc sysroot is ELFv1, so none is
    # used: static outputs run, the others are compared by shape.
    "ppc64": Arch("ppc64", "powerpc64-linux-gnu", "/lib64/ld64.so.2", None,
                  ["qemu-ppc64-static", "-cpu", "power10"], ["-mcpu=power8", "-mabi=elfv2"],
                  "elf64ppc", cc=["clang", "--target=powerpc64-linux-gnu"],
                  mc=["-triple=powerpc64-linux-gnu", "-mcpu=pwr10"], link_m=True,
                  gas_args=["-mpower10"]),
    "loongarch64": Arch("loongarch64", "loongarch64-linux-gnu",
                        "/lib64/ld-linux-loongarch-lp64d.so.1",
                        find_sysroot("loongarch64", "loongarch64-linux-gnu"),
                        ["qemu-loongarch64-static"], ["-mno-relax"], "elf64loongarch",
                        cc=["clang", "--target=loongarch64-linux-gnu"],
                        mc=["-triple=loongarch64-linux-gnu"], link_m=True),
    # Added in the third round (cellkit.py): big-endian s390x, sparc64,
    # ppc32 and m68k, and little-endian sh4, against Debian's cross glibc.
    "s390x": Arch("s390x", "s390x-linux-gnu", "/lib/ld64.so.1",
                  find_sysroot("s390x", "s390x-linux-gnu"), ["qemu-s390x-static"], [],
                  "elf64_s390", cc=["clang", "--target=s390x-linux-gnu"],
                  mc=["-triple=s390x-linux-gnu"], link_m=True),
    "sparc64": Arch("sparc64", "sparc64-linux-gnu", "/lib64/ld-linux.so.2",
                    find_sysroot("sparc64", "sparc64-linux-gnu"), ["qemu-sparc64-static"], [],
                    "elf64_sparc", cc=["python3", os.path.join(HERE, "ccgas.py"), "sparc64"],
                    mc=["-triple=sparcv9-linux-gnu"], link_m=True),
    "ppc32": Arch("ppc32", "powerpc-linux-gnu", "/lib/ld.so.1",
                  find_sysroot("ppc32", "powerpc-linux-gnu"), ["qemu-ppc-static"],
                  ["-msecure-plt"], "elf32ppclinux", cc=["clang", "--target=powerpc-linux-gnu"],
                  mc=["-triple=powerpc-linux-gnu"], link_m=True),
    "m68k": Arch("m68k", "m68k-linux-gnu", "/lib/ld.so.1",
                 find_sysroot("m68k", "m68k-linux-gnu"), ["qemu-m68k-static"], [], "m68kelf",
                 cc=["python3", os.path.join(HERE, "ccgas.py"), "m68k"], link_m=True,
                 gas_args=["-m68020"]),
    "sh4": Arch("sh4", "sh4-linux-gnu", "/lib/ld-linux.so.2",
                find_sysroot("sh4", "sh4-linux-gnu"), ["qemu-sh4-static"], [], "shlelf_linux",
                cc=["python3", os.path.join(HERE, "ccgas.py"), "sh4"], link_m=True),
    # Big-endian twins of an earlier architecture (no big-endian glibc: only
    # static outputs run; triage.TWIN lends the little-endian cells' rules).
    "aarch64_be": Arch("aarch64_be", "aarch64-linux-gnu", "/lib/ld-linux-aarch64_be.so.1", None,
                       ["qemu-aarch64_be-static"], ["-mbranch-protection=none", "-mbig-endian"],
                       "aarch64linuxb", gas=["aarch64-linux-gnu-as", "-EB"],
                       mc=["-triple=aarch64_be-linux-gnu"], link_m=True),
    "armeb": Arch("armeb", "arm-linux-gnueabihf", "/lib/ld-linux-armhf.so.3", None,
                  ["qemu-armeb-static"], ["-marm", "-march=armv7-a", "-mfloat-abi=hard"],
                  "armelfb_linux_eabi", cc=["clang", "--target=armeb-linux-gnueabihf"],
                  mc=["-triple=armebv7a-linux-gnueabihf"], link_m=True, link_extra=["--be8"],
                  gas_args=["-EB", "-march=armv7-a", "-mfloat-abi=hard"]),
    # RV32 with riscv64's GNU binutils (-m elf32lriscv); no riscv32 glibc.
    "riscv32": Arch("riscv32", "riscv64-linux-gnu", "/lib/ld-linux-riscv32-ilp32d.so.1", None,
                    ["qemu-riscv32-static"], ["-mno-relax", "-march=rv32gc", "-mabi=ilp32d"],
                    "elf32lriscv", cc=["clang", "--target=riscv32-linux-gnu"],
                    mc=["-triple=riscv32-linux-gnu"], link_m=True,
                    gas_args=["-march=rv32gc", "-mabi=ilp32d"]),
}
