#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential AArch64/RISC-V/ppc64le ELF correctness under qemu-user.

Identical cross-compiled objects are linked by bald and GNU ld.bfd. Both
outputs must satisfy explicit runtime oracles, and normalized ELF metadata is
compared where layout differences do not matter. The matrix covers relocatable
producer/consumer round trips, static relocations, PIE function/data/TLS
imports, lazy binding and interposition, IFUNC/IRELATIVE, and C++ exceptions
across a DSO boundary. It also verifies that DSOs select and match the link's
target machine.

Usage: difftest-cross.py [--target all|aarch64|riscv64|ppc64le] [--bald PATH]
"""

import argparse
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

import difftest as native

# bald run as `ld` follows LLD unless asked (`ld.lld` follows it regardless);
# these links are compared with GNU ld, so they ask for its behaviour.
os.environ["BALD_PERSONALITY"] = "gnu"
# Nor do they leave slack for relinks.
os.environ["BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL"] = "0"


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")


@dataclass(frozen=True)
class Target:
    name: str
    prefix: str
    qemu: str
    sysroot: str
    machine: str
    reloc_prefix: str
    compile_flags: tuple[str, ...] = ()

    @property
    def cc(self):
        return f"{self.prefix}gcc"

    @property
    def cxx(self):
        return f"{self.prefix}g++"

    @property
    def objdump(self):
        return f"{self.prefix}objdump"

    def compile(self, d, name, body, *, cxx=False, flags=()):
        return native.compile_source(
            d,
            name,
            body,
            compiler=self.cxx if cxx else self.cc,
            flags=(*self.compile_flags, *flags),
        )

    def execute(self, path, expected, preload=None):
        env = dict(os.environ)
        env["QEMU_LD_PREFIX"] = self.sysroot
        env["LD_LIBRARY_PATH"] = os.path.dirname(path)
        env.pop("LD_PRELOAD", None)
        if preload:
            # LD_PRELOAD on qemu itself would try to load a guest DSO into the
            # host process. QEMU_SET_ENV passes it to the emulated process.
            env["QEMU_SET_ENV"] = f"LD_PRELOAD={preload}"
        r = subprocess.run(
            [self.qemu, path], capture_output=True, text=True, env=env, timeout=20
        )
        if r.returncode != 0 or r.stdout != expected:
            raise native.SemanticFailure(
                f"{self.name}/{os.path.basename(path)} runtime mismatch: "
                f"rc={r.returncode}, stdout={r.stdout!r}, expected={expected!r}, "
                f"stderr={r.stderr[-600:]!r}"
            )


TARGETS = {
    "aarch64": Target(
        "aarch64",
        "aarch64-linux-gnu-",
        "qemu-aarch64-static",
        os.environ.get("BALD_TEST_SYSROOT_PREFIX", "") + "/usr/aarch64-linux-gnu",
        "AArch64",
        "R_AARCH64_",
    ),
    "riscv64": Target(
        "riscv64",
        "riscv64-linux-gnu-",
        "qemu-riscv64-static",
        os.environ.get("BALD_TEST_SYSROOT_PREFIX", "") + "/usr/riscv64-linux-gnu",
        "RISC-V",
        "R_RISCV_",
        ("-march=rv64gc", "-mabi=lp64d"),
    ),
    "ppc64le": Target(
        "ppc64le",
        "powerpc64le-linux-gnu-",
        "qemu-ppc64le-static",
        os.environ.get("BALD_TEST_SYSROOT_PREFIX", "") + "/usr/powerpc64le-linux-gnu",
        "PowerPC64",
        "R_PPC64_",
    ),
}


def target_available(t):
    missing = [
        tool
        for tool in (t.cc, t.cxx, t.objdump, t.qemu)
        if shutil.which(tool) is None
    ]
    if not os.path.isdir(t.sysroot):
        missing.append(t.sysroot)
    if missing:
        print(f"skipping: {t.name} cross differential tools missing: {', '.join(missing)}")
        return False
    return True


def linkers(t, stage):
    bald_flags = [f"-B{stage}"]
    return (("bald", bald_flags), ("ref", ["-fuse-ld=bfd"]))


def header(path):
    return native.readelf(path, "-hW")


def custom_metadata(path, names, library_prefixes=()):
    dyn_names = {
        name.split("@", 1)[0]
        for _typ, _bind, _ndx, name in native.dynamic_symbol_rows(path)
        if name.split("@", 1)[0] in names
    }
    reltext = native.readelf(path, "-rW")
    reloc_names = {name for name in names if name in reltext}
    needed = {
        name
        for name in native.needed_libraries(path)
        if any(name.startswith(prefix) for prefix in library_prefixes)
    }
    return dyn_names, reloc_names, needed


def assert_machine(t, path, elf_type):
    text = header(path)
    type_line = next((line for line in text.splitlines() if "Type:" in line), "")
    if t.machine not in text or elf_type not in type_line:
        raise native.SemanticFailure(
            f"{t.name}/{os.path.basename(path)} has wrong ELF header:\n{text}"
        )


def static_sources(t):
    if t.name == "aarch64":
        start = r"""
extern long feature_data;
extern int verify(long);
void _start(void) {
    int rc = verify(feature_data);
    register long x8 asm("x8") = 93;
    register long x0 asm("x0") = rc;
    asm volatile("svc #0" :: "r"(x8), "r"(x0));
}
"""
    elif t.name == "ppc64le":
        # The kernel enters an ELFv2 program with r12 = its entry point, which
        # is what `_start`'s global entry derives r2 from.
        start = r"""
extern long feature_data;
extern int verify(long);
void _start(void) {
    int rc = verify(feature_data);
    register long r0 asm("r0") = 1;
    register long r3 asm("r3") = rc;
    asm volatile("sc" :: "r"(r0), "r"(r3));
}
"""
    else:
        # A freestanding entry has no CRT to establish gp before relaxed
        # small-data accesses. Protect this setup from relaxing to gp itself.
        start = r"""
extern long feature_data;
extern int verify(long);
void _start(void) {
    asm volatile(".option push\n.option norelax\n"
                 "1: auipc gp, %%pcrel_hi(__global_pointer$)\n"
                 "   addi gp, gp, %%pcrel_lo(1b)\n"
                 ".option pop" ::: "gp", "memory");
    int rc = verify(feature_data);
    register long a7 asm("a7") = 93;
    register long a0 asm("a0") = rc;
    asm volatile("ecall" :: "r"(a7), "r"(a0));
}
"""
    definitions = """
long feature_data = 35;
__attribute__((noinline)) int add7(int x) { return x + 7; }
int (*feature_ptr)(int) = add7;
__attribute__((noinline)) int verify(long x) { return feature_ptr((int)x) == 42 ? 0 : 1; }
"""
    return start, definitions


def elf_flags(path):
    with open(path, "rb") as f:
        header_bytes = f.read(52)
    if len(header_bytes) != 52 or header_bytes[:4] != b"\x7fELF":
        raise native.SemanticFailure(f"{path}: truncated or non-ELF header")
    return int.from_bytes(header_bytes[48:52], "little")


def relocatable_roundtrip(t, d, stage):
    start_src, defs_src = static_sources(t)
    extra = ("-O1", "-ffreestanding", "-fno-pic", "-mrelax") if t.name == "riscv64" else (
        "-O1",
        "-ffreestanding",
        "-fno-pic",
    )
    start = t.compile(d, "partial-start.c", start_src, flags=extra)
    defs = t.compile(d, "partial-defs.c", defs_src, flags=extra)
    inputs = [start, defs]
    if t.name == "aarch64":
        inputs.append(
            t.compile(
                d,
                "variant-pcs.s",
                ".text\n.global variant_target\n.hidden variant_target\n"
                ".type variant_target, %function\n.variant_pcs variant_target\n"
                "variant_target:\n  ret\n.size variant_target, .-variant_target\n"
                ".section .note.GNU-stack,\"\",%progbits\n",
            )
        )
    elif t.name == "riscv64":
        # Put a non-RVC double-float object first. The output must union the
        # later rv64gc inputs' RVC bit rather than copying this object's flags.
        inputs.insert(
            0,
            t.compile(
                d,
                "non-rvc.s",
                ".text\n.global non_rvc_marker\n.type non_rvc_marker, @function\n"
                "non_rvc_marker:\n  ret\n.size non_rvc_marker, .-non_rvc_marker\n"
                ".section .note.GNU-stack,\"\",@progbits\n",
                flags=("-march=rv64imafd", "-mabi=lp64d"),
            ),
        )

    input_flags = elf_flags(start)
    for producer, producer_picker in linkers(t, stage):
        partial = os.path.join(d, f"partial.{producer}.o")
        native.link_output(
            d,
            t.cc,
            partial,
            inputs,
            producer_picker,
            ("-nostdlib", "-r"),
        )
        assert_machine(t, partial, "REL")
        if elf_flags(partial) != input_flags:
            raise native.SemanticFailure(
                f"{t.name}/{producer}: partial-link flags {elf_flags(partial):#x} "
                f"differ from input {input_flags:#x}"
            )
        if t.name == "aarch64" and "VARIANT_PCS" not in native.readelf(partial, "-sW"):
            raise native.SemanticFailure(
                f"{t.name}/{producer}: partial link lost STO_AARCH64_VARIANT_PCS"
            )

        for consumer, consumer_picker in linkers(t, stage):
            exe = os.path.join(d, f"partial.{producer}-final.{consumer}")
            native.link_output(
                d,
                t.cc,
                exe,
                [partial],
                consumer_picker,
                ("-nostdlib", "-static", "-no-pie", "-Wl,-e,_start"),
            )
            assert_machine(t, exe, "EXEC")
            t.execute(exe, "")

    if t.name == "riscv64":
        # Float ABI is not a capability bit: soft/single/double objects use
        # incompatible calling conventions, and both linkers must reject a
        # mixed partial link instead of choosing whichever object came first.
        for abi, march in (("soft", "rv64i"), ("single", "rv64imafc")):
            incompatible = t.compile(
                d,
                f"{abi}-float.s",
                ".section .note.GNU-stack,\"\",@progbits\n",
                flags=("-march=" + march, "-mabi=lp64" + ("f" if abi == "single" else "")),
            )
            for linker, picker in linkers(t, stage):
                out = os.path.join(d, f"incompatible-{abi}.{linker}.o")
                result = subprocess.run(
                    [t.cc, "-nostdlib", "-r", "-o", out, incompatible, start, *picker],
                    cwd=d,
                    capture_output=True,
                    text=True,
                )
                if result.returncode == 0:
                    raise native.SemanticFailure(
                        f"riscv64/{linker}: accepted mixed {abi}/double-float objects"
                    )


def static_relocations(t, d, stage):
    start_src, defs_src = static_sources(t)
    extra = ("-O1", "-ffreestanding", "-fno-pic", "-mrelax") if t.name == "riscv64" else (
        "-O1",
        "-ffreestanding",
        "-fno-pic",
    )
    start = t.compile(d, "start.c", start_src, flags=extra)
    defs = t.compile(d, "defs.c", defs_src, flags=extra)
    if t.name == "riscv64":
        input_relocs = native.readelf(start, "-rW")
        if "R_RISCV_CALL_PLT" not in input_relocs or "R_RISCV_RELAX" not in input_relocs:
            raise native.SemanticFailure("riscv64 static fixture lacks CALL_PLT+RELAX")

    outputs = {}
    for linker, picker in linkers(t, stage):
        exe = os.path.join(d, f"static.{linker}")
        native.link_output(
            d,
            t.cc,
            exe,
            [start, defs],
            picker,
            ("-nostdlib", "-static", "-no-pie", "-Wl,-e,_start"),
        )
        t.execute(exe, "")
        assert_machine(t, exe, "EXEC")
        outputs[linker] = exe

    if t.name == "riscv64":
        # Both linkers must consume the blessed auipc+jalr CALL_PLT pair into
        # one in-range jal. Total .text size is intentionally not compared:
        # GNU ld and bald make different, legal padding/layout choices around
        # unrelated functions; executing both catches bad ALIGN fix-ups.
        for linker, exe in outputs.items():
            dis = native.checked([t.objdump, "-d", exe], d, "objdump").stdout
            call = next((line for line in dis.splitlines() if "<verify>" in line and ":" in line), "")
            if not re.search(r"\bjal\b", call):
                raise native.SemanticFailure(f"{linker}: call to verify was not relaxed to jal: {call}")


def dynamic_imports(t, d, stage):
    lib = t.compile(
        d,
        "features.c",
        "int feature_data=30; __thread int feature_tls=9;\n"
        "int feature_fn(int x){ return x+7; }\n",
        flags=("-O2", "-fPIC"),
    )
    main = t.compile(
        d,
        "features-main.c",
        "#include <stdio.h>\nextern int feature_data, feature_fn(int); "
        "extern __thread int feature_tls;\n"
        "int main(void){ feature_tls+=3; int v=feature_fn(5)+feature_data+feature_tls; "
        "printf(\"features=%d\\n\",v); return v==54?0:1; }\n",
        flags=("-O2", "-fPIE"),
    )
    signatures = {}
    names = {"feature_fn", "feature_data", "feature_tls"}
    for linker, picker in linkers(t, stage):
        outdir = os.path.join(d, linker)
        os.makedirs(outdir)
        so = os.path.join(outdir, "libfeatures.so")
        native.link_output(
            d,
            t.cc,
            so,
            [lib],
            picker,
            ("-shared", "-Wl,-soname,libfeatures.so"),
        )
        exe = os.path.join(outdir, "features")
        native.link_output(
            d,
            t.cc,
            exe,
            [main, so],
            picker,
            ("-pie", "-Wl,-z,relro", "-Wl,-rpath,$ORIGIN"),
        )
        t.execute(exe, "features=54\n")
        assert_machine(t, exe, "DYN")
        phdrs = native.readelf(exe, "-lW")
        if "GNU_RELRO" not in phdrs or "TLS" not in native.readelf(so, "-lW"):
            raise native.SemanticFailure(f"{t.name}/{linker}: RELRO or DSO PT_TLS missing")
        relocs = native.readelf(exe, "-rW")
        if t.reloc_prefix not in relocs:
            raise native.SemanticFailure(f"{t.name}/{linker}: target dynamic relocations missing")
        signatures[linker] = custom_metadata(exe, names, ("libfeatures",))
        dyn_names, reloc_names, needed = signatures[linker]
        if dyn_names != names or reloc_names != names or needed != {"libfeatures.so"}:
            raise native.SemanticFailure(
                f"{t.name}/{linker}: incomplete import metadata: {signatures[linker]}"
            )
    if signatures["bald"] != signatures["ref"]:
        raise native.SemanticFailure(f"{t.name}: normalized import metadata differs")


def lazy_interposition(t, d, stage):
    lib = t.compile(
        d,
        "interpose-lib.c",
        "__attribute__((noinline)) int helper(int x){return x+1;}\n"
        "int compute(int x){return helper(x)*10;}\n",
        flags=("-O2", "-fPIC"),
    )
    preload = t.compile(
        d,
        "preload.c",
        "int helper(int x){return x+1000;}\n",
        flags=("-O2", "-fPIC"),
    )
    main = t.compile(
        d,
        "interpose-main.c",
        "#include <stdio.h>\nextern int compute(int);\n"
        "int main(void){printf(\"interpose=%d\\n\",compute(5));return 0;}\n",
        flags=("-O2",),
    )
    pre_so = os.path.join(d, "libpreload.so")
    native.link_output(d, t.cc, pre_so, [preload], ["-fuse-ld=bfd"], ("-shared",))

    signatures = {}
    for linker, picker in linkers(t, stage):
        outdir = os.path.join(d, linker)
        os.makedirs(outdir)
        so = os.path.join(outdir, "libinterpose.so")
        native.link_output(
            d,
            t.cc,
            so,
            [lib],
            picker,
            ("-shared", "-Wl,-soname,libinterpose.so", "-Wl,-z,relro"),
        )
        exe = os.path.join(outdir, "interpose")
        native.link_output(
            d,
            t.cc,
            exe,
            [main, so],
            picker,
            ("-no-pie", "-Wl,-z,relro", "-Wl,-rpath,$ORIGIN"),
        )
        t.execute(exe, "interpose=60\n")
        t.execute(exe, "interpose=10050\n", pre_so)
        dynamic = native.readelf(so, "-dW")
        relocs = native.readelf(so, "-rW")
        if "BIND_NOW" in dynamic or "GNU_RELRO" not in native.readelf(so, "-lW"):
            raise native.SemanticFailure(f"{t.name}/{linker}: not a lazy partial-RELRO DSO")
        # ppc64 spells it R_PPC64_JMP_SLOT.
        slot = ("JUMP_SLOT", "JMP_SLOT")
        if not any(
            any(s in line for s in slot) and "helper" in line for line in relocs.splitlines()
        ):
            raise native.SemanticFailure(f"{t.name}/{linker}: helper lacks JUMP_SLOT")
        signatures[linker] = custom_metadata(so, {"helper"})[:2]
    if signatures["bald"] != signatures["ref"]:
        raise native.SemanticFailure(f"{t.name}: normalized interposition metadata differs")


def ifunc_irelative(t, d, stage):
    definition = t.compile(
        d,
        "ifunc-def.c",
        "static int real(int x){return x+100;}\n"
        "static int (*resolve(void))(int){return real;}\n"
        "int chosen(int) __attribute__((ifunc(\"resolve\")));\n",
        flags=("-O2", "-fPIC"),
    )
    use = t.compile(
        d,
        "ifunc-main.c",
        "#include <stdio.h>\nextern int chosen(int); static int (*fp)(int)=chosen;\n"
        "int main(void){int v=chosen(5)+fp(6);printf(\"ifunc=%d\\n\",v);return v==211?0:1;}\n",
        flags=("-O2", "-fPIE"),
    )
    for linker, picker in linkers(t, stage):
        exe = os.path.join(d, f"ifunc.{linker}")
        native.link_output(d, t.cc, exe, [definition, use], picker, ("-pie",))
        t.execute(exe, "ifunc=211\n")
        relocs = native.readelf(exe, "-rW")
        if "IRELATIVE" not in relocs or t.reloc_prefix not in relocs:
            raise native.SemanticFailure(f"{t.name}/{linker}: no target IRELATIVE relocation")


def dso_ifunc_import(t, d, stage):
    definition = t.compile(
        d,
        "dso-ifunc-def.c",
        "static int real(int x){return x+200;}\n"
        "static int (*resolve(void))(int){return real;}\n"
        "int remote(int) __attribute__((ifunc(\"resolve\")));\n",
        flags=("-O2", "-fPIC"),
    )
    use = t.compile(
        d,
        "dso-ifunc-main.c",
        "#include <stdio.h>\nextern int remote(int);\n"
        "int main(void){int v=remote(5);printf(\"dso-ifunc=%d\\n\",v);return v==205?0:1;}\n",
        flags=("-O2",),
    )

    def symbol_type(path, name):
        matches = {
            typ
            for typ, _bind, _ndx, symbol in native.dynamic_symbol_rows(path)
            if symbol.split("@", 1)[0] == name
        }
        if len(matches) != 1:
            raise native.SemanticFailure(
                f"{t.name}/{os.path.basename(path)}: dynamic types for {name}: {matches}"
            )
        return matches.pop()

    for producer, producer_picker in linkers(t, stage):
        outdir = os.path.join(d, producer)
        os.makedirs(outdir)
        so = os.path.join(outdir, "libremote.so")
        native.link_output(
            d,
            t.cc,
            so,
            [definition],
            producer_picker,
            ("-shared", "-Wl,-soname,libremote.so"),
        )
        if symbol_type(so, "remote") != "IFUNC" or "UNIX - GNU" not in header(so):
            raise native.SemanticFailure(
                f"{t.name}/{producer}: provider did not publish a GNU IFUNC"
            )

        for consumer, consumer_picker in linkers(t, stage):
            exe = os.path.join(outdir, f"dso-ifunc.{consumer}")
            native.link_output(
                d,
                t.cc,
                exe,
                [use, so],
                consumer_picker,
                ("-Wl,-rpath,$ORIGIN",),
            )
            t.execute(exe, "dso-ifunc=205\n")
            if symbol_type(exe, "remote") != "FUNC":
                raise native.SemanticFailure(
                    f"{t.name}/{producer}-{consumer}: IFUNC import is not FUNC"
                )
            if "UNIX - System V" not in header(exe):
                raise native.SemanticFailure(
                    f"{t.name}/{producer}-{consumer}: consumer unnecessarily claims GNU OSABI"
                )


def cxx_exceptions(t, d, stage):
    thrower = t.compile(
        d,
        "thrower.cpp",
        "#include <stdexcept>\nextern \"C\" void throw_value(void){"
        "throw std::runtime_error(\"cross-matrix\");}\n",
        cxx=True,
        flags=("-O2", "-fPIC"),
    )
    catcher = t.compile(
        d,
        "catcher.cpp",
        "#include <cstdio>\n#include <stdexcept>\n#include <string>\n"
        "extern \"C\" void throw_value(void);\n"
        "int main(){try{throw_value();}catch(const std::runtime_error&e){"
        "if(std::string(e.what())==\"cross-matrix\"){puts(\"caught\");return 0;}}return 1;}\n",
        cxx=True,
        flags=("-O2",),
    )
    for linker, picker in linkers(t, stage):
        outdir = os.path.join(d, linker)
        os.makedirs(outdir)
        so = os.path.join(outdir, "libthrow.so")
        native.link_output(
            d, t.cxx, so, [thrower], picker, ("-shared", "-Wl,-soname,libthrow.so")
        )
        exe = os.path.join(outdir, "catcher")
        native.link_output(
            d, t.cxx, exe, [catcher, so], picker, ("-Wl,-rpath,$ORIGIN",)
        )
        t.execute(exe, "caught\n")
        for image in (exe, so):
            sections = native.readelf(image, "-SW")
            if ".eh_frame" not in sections or ".eh_frame_hdr" not in sections:
                raise native.SemanticFailure(
                    f"{t.name}/{linker}/{os.path.basename(image)}: unwind sections missing"
                )
        if "libthrow.so" not in native.needed_libraries(exe):
            raise native.SemanticFailure(f"{t.name}/{linker}: libthrow DT_NEEDED missing")


def dso_machine(t, d, stage):
    target_obj = t.compile(
        d,
        "target-dso.c",
        "int target_export(void){return 11;} "
        "long feature_data=35; int verify(long x){return x==35?0:1;}\n",
        flags=("-fPIC",),
    )
    target_so = os.path.join(d, "libtarget.so")
    native.link_output(
        d,
        t.cc,
        target_so,
        [target_obj],
        ["-fuse-ld=bfd"],
        ("-shared", "-nostdlib", "-Wl,-soname,libtarget.so"),
    )

    # With no regular object, the first DSO still selects the output machine.
    for linker, picker in linkers(t, stage):
        # GNU ld's ppc64 backend refuses to write the ABI-version-0 output it
        # would make of ABI-2 DSOs alone.
        if t.name == "ppc64le" and linker == "ref":
            continue
        out = os.path.join(d, f"dso-only.{linker}.so")
        native.link_output(d, t.cc, out, [target_so], picker, ("-shared", "-nostdlib"))
        assert_machine(t, out, "DYN")
        if elf_flags(out) != elf_flags(target_so):
            raise native.SemanticFailure(
                f"{t.name}/{linker}: DSO-only flags {elf_flags(out):#x} "
                f"differ from input {elf_flags(target_so):#x}"
            )

    wrong_obj = native.compile_source(
        d,
        "wrong-machine.c",
        "long feature_data=35; int verify(long x){return x==35?0:1;}\n",
        flags=("-fPIC",),
    )
    wrong_so = os.path.join(d, "libwrong-machine.so")
    native.link_output(
        d,
        "gcc",
        wrong_so,
        [wrong_obj],
        ["-fuse-ld=bfd"],
        ("-shared", "-nostdlib", "-Wl,-soname,libwrong-machine.so"),
    )
    start_src, _ = static_sources(t)
    start = t.compile(d, "wrong-machine-start.c", start_src, flags=("-fno-pic",))

    # ELF moves an extended section count into section header 0 and sets
    # e_shnum to zero. This is required in the reserved-index range, and is
    # valid for a smaller table too. Link and execute through the DSO so both
    # linkers must recover its dynsym and the runtime loader maps that image.
    extended_so = os.path.join(d, "libextended.so")
    native.link_output(
        d,
        t.cc,
        extended_so,
        [target_obj],
        ["-fuse-ld=bfd"],
        ("-shared", "-nostdlib", "-Wl,-soname,libextended.so"),
    )
    with open(extended_so, "r+b") as f:
        image = bytearray(f.read())
        shoff = int.from_bytes(image[40:48], "little")
        shnum = int.from_bytes(image[60:62], "little")
        image[shoff + 32 : shoff + 40] = shnum.to_bytes(8, "little")
        image[60:62] = b"\0\0"
        f.seek(0)
        f.write(image)
    for linker, picker in linkers(t, stage):
        out = os.path.join(d, f"extended-shnum.{linker}")
        native.link_output(
            d,
            t.cc,
            out,
            [start, extended_so],
            picker,
            ("-nostdlib", "-no-pie", "-Wl,-e,_start"),
        )
        t.execute(out, "")

    # Classification only needs the ELF magic and e_type. Ensure the DSO
    # parser itself rejects an otherwise valid, same-machine ELF with an
    # unsupported class or byte order. The remaining ELF64 fields stay
    # intact so a linker which misses this check can complete the link.
    incompatible = []
    for reason, offset, value in (
        ("ELFCLASS32", 4, 1),
        ("big-endian", 5, 2),
    ):
        malformed_so = os.path.join(d, f"lib{reason}.so")
        shutil.copyfile(target_so, malformed_so)
        with open(malformed_so, "r+b") as f:
            image = bytearray(f.read())
            image[offset] = value
            f.seek(0)
            f.write(image)
        incompatible.append((reason, malformed_so))

    incompatible.append(("x86-64", wrong_so))
    if t.name == "riscv64":
        soft_obj = t.compile(
            d,
            "soft-dso.c",
            "long feature_data=35; int verify(long x){return x==35?0:1;}\n",
            flags=("-march=rv64i", "-mabi=lp64", "-fPIC"),
        )
        soft_so = os.path.join(d, "libsoft.so")
        native.link_output(
            d,
            t.cc,
            soft_so,
            [soft_obj],
            ["-fuse-ld=bfd"],
            (
                "-shared",
                "-nostdlib",
                "-march=rv64i",
                "-mabi=lp64",
                "-Wl,-soname,libsoft.so",
            ),
        )
        incompatible.append(("soft-float", soft_so))

    for reason, incompatible_so in incompatible:
        for linker, picker in linkers(t, stage):
            out = os.path.join(d, f"incompatible-{reason}.{linker}")
            result = subprocess.run(
                [
                    t.cc,
                    "-nostdlib",
                    "-no-pie",
                    "-Wl,-e,_start",
                    "-o",
                    out,
                    start,
                    incompatible_so,
                    *picker,
                ],
                cwd=d,
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                raise native.SemanticFailure(
                    f"{t.name}/{linker}: accepted an incompatible {reason} DSO"
                )


CASES = (
    ("relocatable-producer-consumer-roundtrip", relocatable_roundtrip),
    ("static-relocations-and-relaxation", static_relocations),
    ("pie-function-data-tls-imports", dynamic_imports),
    ("shared-lazy-binding-interposition", lazy_interposition),
    ("ifunc-irelative", ifunc_irelative),
    ("cross-dso-ifunc-import", dso_ifunc_import),
    ("cross-dso-cxx-exceptions", cxx_exceptions),
    ("dso-machine-selection-and-rejection", dso_machine),
)


def run_target(t, bald):
    failures = 0
    with tempfile.TemporaryDirectory(prefix=f"difftest-{t.name}-") as root:
        stage = os.path.join(root, "bald-ld")
        os.makedirs(stage)
        os.symlink(os.path.abspath(bald), os.path.join(stage, "ld"))
        for i, (name, case) in enumerate(CASES, 1):
            d = os.path.join(root, name)
            os.makedirs(d)
            try:
                case(t, d, stage)
                print(f"[{t.name} {i}/{len(CASES)}] {name}: ok")
            except (OSError, subprocess.TimeoutExpired, native.SemanticFailure) as e:
                failures += 1
                print(f"[{t.name} {i}/{len(CASES)}] {name}: FAIL\n  {e}")
    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=("all", *TARGETS), default="all")
    parser.add_argument("--bald", default=BALD)
    args = parser.parse_args()
    if not os.path.exists(args.bald):
        raise SystemExit(f"build the release binary first ({args.bald} missing)")

    selected = TARGETS.values() if args.target == "all" else (TARGETS[args.target],)
    selected = [t for t in selected if target_available(t)]
    if not selected:
        print("skipping: no cross-ELF target can be tested")
        return
    failures = sum(run_target(t, args.bald) for t in selected)
    total = len(selected) * len(CASES)
    print(f"done: {total - failures}/{total} cross-ELF semantic cases passed")
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
