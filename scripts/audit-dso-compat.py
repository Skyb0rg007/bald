#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Deterministic GNU/Bald compatibility audit for ELF shared objects.

This is a discovery harness, not a pass/fail regression suite. It constructs a
runnable versioned DSO, applies one structured mutation per case, and compares
GNU ld.bfd with Bald at three boundaries: link acceptance, runtime behaviour,
and selected output dynamic metadata. Mismatches are preserved with --keep so
confirmed cases can be promoted into focused differential regressions.
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass

from reference_lld import reference_lld


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BALD = os.path.join(ROOT, "target", "release", "bald")

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_DYNAMIC = 6
SHT_DYNSYM = 11
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERSYM = 0x6FFFFFFF
DT_NULL = 0
DT_NEEDED = 1
DT_SONAME = 14
DT_DEBUG = 21


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    validity: str
    mutate: object


@dataclass
class Result:
    state: str
    signature: tuple = ()
    stderr: str = ""


def run(cmd, *, cwd=None, check=True, env=None, timeout=None):
    result = subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, env=env, timeout=timeout
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n{result.stderr}"
        )
    return result


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


def p16(data, off, value):
    struct.pack_into("<H", data, off, value)


def p32(data, off, value):
    struct.pack_into("<I", data, off, value)


def p64(data, off, value):
    struct.pack_into("<Q", data, off, value)


def c_string(data, start, limit):
    end = data.find(b"\0", start, limit)
    if end < 0:
        end = limit
    return bytes(data[start:end])


class Elf:
    def __init__(self, data):
        self.data = data
        self.shoff = u64(data, 40)
        self.shentsize = u16(data, 58)
        self.shnum = u16(data, 60)
        if self.shnum == 0 and self.shoff:
            self.shnum = u64(data, self.shoff + 32)
        if self.shentsize < 64 or self.shoff + self.shentsize * self.shnum > len(data):
            raise ValueError("base image has an invalid section table")
        self.sections = []
        for i in range(self.shnum):
            off = self.shoff + i * self.shentsize
            self.sections.append(
                {
                    "index": i,
                    "header": off,
                    "type": u32(data, off + 4),
                    "offset": u64(data, off + 24),
                    "size": u64(data, off + 32),
                    "link": u32(data, off + 40),
                    "entsize": u64(data, off + 56),
                }
            )
        self.dynsym = self.one(SHT_DYNSYM)
        self.dynamic = self.one(SHT_DYNAMIC)
        self.versym = self.optional(SHT_GNU_VERSYM)
        self.verdef = self.optional(SHT_GNU_VERDEF)
        self.dynstr = self.sections[self.dynsym["link"]]
        self.symbols = {}
        for i in range(self.dynsym["size"] // 24):
            off = self.dynsym["offset"] + i * 24
            name_off = u32(data, off)
            start = self.dynstr["offset"] + name_off
            limit = self.dynstr["offset"] + self.dynstr["size"]
            if start <= limit:
                name = c_string(data, start, limit).decode("utf-8", "replace")
                if name:
                    self.symbols[name] = (i, off)
        self.dynamic_tags = {}
        for i in range(self.dynamic["size"] // 16):
            off = self.dynamic["offset"] + i * 16
            tag = struct.unpack_from("<q", data, off)[0]
            self.dynamic_tags.setdefault(tag, []).append(off)
            if tag == DT_NULL:
                break

    def one(self, section_type):
        found = [s for s in self.sections if s["type"] == section_type]
        if len(found) != 1:
            raise ValueError(f"expected one section type {section_type:#x}, found {len(found)}")
        return found[0]

    def optional(self, section_type):
        return next((s for s in self.sections if s["type"] == section_type), None)

    def symbol(self, name):
        return self.symbols[name]

    def tag(self, tag):
        return self.dynamic_tags[tag][0]


def mutate_cases(info):
    verify_index, verify = info.symbol("verify")
    _data_index, feature_data = info.symbol("feature_data")
    dynsym_h = info.dynsym["header"]
    dynamic_h = info.dynamic["header"]
    soname = info.tag(DT_SONAME)
    needed = info.tag(DT_NEEDED)

    def identity(_b):
        pass

    def extended_shnum(b):
        p64(b, info.shoff + 32, info.shnum)
        p16(b, 60, 0)

    def sectionless(b):
        p64(b, 40, 0)
        p16(b, 60, 0)
        p16(b, 62, 0)

    def no_shstrtab(b):
        p16(b, 62, 0)
        for section in info.sections:
            p32(b, section["header"], 0)

    def extended_shstrtab(b):
        p32(b, info.shoff + 40, u16(b, 62))
        p16(b, 62, 0xFFFF)

    def byte(off, value):
        return lambda b: b.__setitem__(off, value)

    def half(off, value):
        return lambda b: p16(b, off, value)

    def word(off, value):
        return lambda b: p32(b, off, value)

    def xword(off, value):
        return lambda b: p64(b, off, value)

    def sym_other(value):
        return byte(verify + 5, value)

    def sym_binding(value):
        return byte(verify + 4, (value << 4) | (info.data[verify + 4] & 0xF))

    def remove_soname(b):
        struct.pack_into("<q", b, soname, DT_DEBUG)

    def remove_verdef(b):
        p32(b, info.verdef["header"] + 4, SHT_NULL)

    cases = [
        Case("baseline", "control", "valid", identity),
        Case("extended-shnum", "header", "valid", extended_shnum),
        Case("sectionless", "header", "valid", sectionless),
        Case("no-shstrtab", "header", "valid", no_shstrtab),
        Case("extended-shstrtab", "header", "valid", extended_shstrtab),
        Case("ei-version-zero", "header", "malformed", byte(6, 0)),
        Case("e-version-zero", "header", "malformed", word(20, 0)),
        Case("ehsize-zero", "header", "malformed", half(52, 0)),
        Case("phentsize-zero", "header", "malformed", half(54, 0)),
        Case("shentsize-zero", "header", "malformed", half(58, 0)),
        Case("shentsize-65", "header", "malformed", half(58, 65)),
        Case("shnum-too-large", "header", "malformed", half(60, info.shnum + 1)),
        Case("verify-protected", "visibility", "valid", sym_other(3)),
        Case("verify-hidden", "visibility", "malformed", sym_other(2)),
        Case("verify-internal", "visibility", "malformed", sym_other(1)),
        Case("verify-weak", "binding", "valid", sym_binding(2)),
        Case("verify-local", "binding", "malformed", sym_binding(0)),
        Case(
            "verify-name-oob",
            "dynsym",
            "malformed",
            word(verify, info.dynstr["size"] + 8),
        ),
        Case(
            "dynsym-size-minus-one",
            "dynsym",
            "malformed",
            xword(dynsym_h + 32, info.dynsym["size"] - 1),
        ),
        Case(
            "dynsym-size-plus-one",
            "dynsym",
            "malformed",
            xword(dynsym_h + 32, info.dynsym["size"] + 1),
        ),
        Case("dynsym-entsize-zero", "dynsym", "malformed", xword(dynsym_h + 56, 0)),
        Case("dynsym-entsize-32", "dynsym", "malformed", xword(dynsym_h + 56, 32)),
        Case("dynsym-info-zero", "dynsym", "malformed", word(dynsym_h + 44, 0)),
        Case(
            "dynsym-info-oob",
            "dynsym",
            "malformed",
            word(dynsym_h + 44, info.dynsym["size"] // 24 + 1),
        ),
        Case(
            "dynsym-link-oob",
            "dynsym",
            "malformed",
            word(dynsym_h + 40, info.shnum + 4),
        ),
        Case(
            "dynstr-wrong-type",
            "dynsym",
            "malformed",
            word(info.dynstr["header"] + 4, SHT_PROGBITS),
        ),
        Case(
            "dynamic-size-minus-one",
            "dynamic",
            "malformed",
            xword(dynamic_h + 32, info.dynamic["size"] - 1),
        ),
        Case("dynamic-entsize-zero", "dynamic", "malformed", xword(dynamic_h + 56, 0)),
        Case(
            "dynamic-link-dynsym",
            "dynamic",
            "malformed",
            word(dynamic_h + 40, info.dynsym["index"]),
        ),
        Case("soname-removed", "dynamic", "valid", remove_soname),
        Case("soname-empty", "dynamic", "malformed", xword(soname + 8, 0)),
        Case(
            "soname-oob",
            "dynamic",
            "malformed",
            xword(soname + 8, info.dynstr["size"] + 8),
        ),
        Case("needed-empty", "dynamic", "malformed", xword(needed + 8, 0)),
        Case(
            "needed-oob",
            "dynamic",
            "malformed",
            xword(needed + 8, info.dynstr["size"] + 8),
        ),
        Case(
            "needed-removed",
            "dynamic",
            "malformed",
            lambda b: struct.pack_into("<q", b, needed, DT_DEBUG),
        ),
    ]
    if info.versym and info.verdef:
        cases.extend(
            [
                Case(
                    "versym-size-short",
                    "versioning",
                    "malformed",
                    xword(info.versym["header"] + 32, 2),
                ),
                Case(
                    "versym-section-missing",
                    "versioning",
                    "malformed",
                    word(info.versym["header"] + 4, SHT_NULL),
                ),
                Case(
                    "versym-entsize-zero",
                    "versioning",
                    "malformed",
                    xword(info.versym["header"] + 56, 0),
                ),
                Case(
                    "versym-entsize-four",
                    "versioning",
                    "malformed",
                    xword(info.versym["header"] + 56, 4),
                ),
                Case(
                    "versym-link-oob",
                    "versioning",
                    "malformed",
                    word(info.versym["header"] + 40, info.shnum + 4),
                ),
                Case(
                    "verify-versym-unknown",
                    "versioning",
                    "malformed",
                    half(info.versym["offset"] + verify_index * 2, 0x123),
                ),
                Case("verdef-missing", "versioning", "malformed", remove_verdef),
                Case(
                    "verdef-link-dynsym",
                    "versioning",
                    "malformed",
                    word(info.verdef["header"] + 40, info.dynsym["index"]),
                ),
                Case(
                    "verdef-aux-oob",
                    "versioning",
                    "malformed",
                    word(info.verdef["offset"] + 12, info.verdef["size"] + 64),
                ),
                Case(
                    "verdef-next-one",
                    "versioning",
                    "malformed",
                    word(info.verdef["offset"] + 16, 1),
                ),
                Case(
                    "verdef-next-oob",
                    "versioning",
                    "malformed",
                    word(info.verdef["offset"] + 16, info.verdef["size"] + 64),
                ),
            ]
        )
    return cases


def build_seed(work):
    write(os.path.join(work, "dep.c"), "int dep(void){return 7;}\n")
    run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-nostdlib",
            "-Wl,-soname,libdep.so",
            "-o",
            os.path.join(work, "libdep.so"),
            os.path.join(work, "dep.c"),
        ]
    )
    write(
        os.path.join(work, "probe.c"),
        "extern int dep(void); long feature_data=35; "
        "int verify(long x){return x==35 && dep()==7 ? 0 : 1;}\n",
    )
    write(
        os.path.join(work, "probe.map"),
        "PROBE_1 { global: feature_data; verify; local: *; };\n",
    )
    run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-nostdlib",
            "-Wl,-soname,libprobe.so",
            "-Wl,-rpath,$ORIGIN",
            "-Wl,--version-script=" + os.path.join(work, "probe.map"),
            "-L" + work,
            "-o",
            os.path.join(work, "libprobe.so"),
            os.path.join(work, "probe.c"),
            "-ldep",
        ]
    )
    write(
        os.path.join(work, "start.c"),
        "extern long feature_data; extern int verify(long); "
        "void _start(void){long r=verify(feature_data); "
        "__asm__ volatile(\"mov %0,%%rdi; mov $60,%%rax; syscall\"::\"r\"(r):"
        "\"rax\",\"rdi\",\"memory\");}\n",
    )
    run(
        [
            "gcc",
            "-c",
            "-fno-pic",
            "-fno-pie",
            "-o",
            os.path.join(work, "start.o"),
            os.path.join(work, "start.c"),
        ]
    )


def output_signature(path):
    dynamic = run(["readelf", "-dW", path]).stdout
    needed = tuple(re.findall(r"Shared library: \[(.*?)\]", dynamic))
    symbols = []
    symtab = run(["readelf", "--dyn-syms", "-W", path]).stdout
    for line in symtab.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].rstrip(":").isdigit():
            continue
        name = fields[7]
        base = name.split("@", 1)[0]
        if base in ("feature_data", "verify", "dep"):
            defined = "UND" if fields[6] == "UND" else "DEF"
            symbols.append((name, fields[3], fields[4], fields[5], defined))
    return needed, tuple(sorted(symbols))


def link_one(linker, bald, case_dir, start):
    output = os.path.join(case_dir, linker + ".out")
    binary = {"gnu": "ld.bfd", "lld": reference_lld("ld.lld"), "bald": bald}[linker]
    try:
        result = run(
            [
                binary,
                "-dynamic-linker",
                "/lib64/ld-linux-x86-64.so.2",
                "-e",
                "_start",
                "-rpath-link",
                case_dir,
                "-o",
                output,
                start,
                os.path.join(case_dir, "libprobe.so"),
            ],
            check=False,
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return Result("timeout")
    stderr = result.stderr.strip().replace("\n", " | ")
    if result.returncode != 0:
        return Result(f"reject({result.returncode})", stderr=stderr)
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = case_dir
    try:
        runtime = run([output], check=False, env=env, timeout=5)
    except subprocess.TimeoutExpired:
        return Result("runtime-timeout")
    if runtime.returncode != 0:
        detail = runtime.stderr.strip().replace("\n", " | ")
        return Result(f"runtime({runtime.returncode})", stderr=detail or stderr)
    return Result("ok", output_signature(output), stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bald", default=DEFAULT_BALD)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--all", action="store_true", help="print matching rows too")
    args = parser.parse_args()
    if not os.path.isfile(args.bald):
        parser.error(f"Bald binary not found: {args.bald}")
    if shutil.which("ld.bfd") is None:
        parser.error("ld.bfd is required")
    work = tempfile.mkdtemp(prefix="bald-dso-audit-")
    try:
        build_seed(work)
        seed_path = os.path.join(work, "libprobe.so")
        with open(seed_path, "rb") as f:
            seed = bytearray(f.read())
        info = Elf(seed)
        cases = mutate_cases(info)
        mismatches = []
        baseline_relation = None
        print("case\tcategory\tvalidity\ttriage\tGNU\tLLD\tBald\tmetadata")
        for case in cases:
            case_dir = os.path.join(work, "cases", case.name)
            os.makedirs(case_dir)
            image = bytearray(seed)
            case.mutate(image)
            with open(os.path.join(case_dir, "libprobe.so"), "wb") as f:
                f.write(image)
            shutil.copy2(os.path.join(work, "libdep.so"), case_dir)
            gnu = link_one("gnu", args.bald, case_dir, os.path.join(work, "start.o"))
            lld = link_one("lld", args.bald, case_dir, os.path.join(work, "start.o"))
            bald = link_one("bald", args.bald, case_dir, os.path.join(work, "start.o"))
            relation = (gnu.signature, lld.signature, bald.signature)
            if case.name == "baseline":
                baseline_relation = relation
            metadata_diff = not (gnu.signature == lld.signature == bald.signature)
            inherited = case.name != "baseline" and relation == baseline_relation
            metadata = "baseline-diff" if inherited else ("DIFF" if metadata_diff else "same")
            state_relation = (gnu.state, lld.state, bald.state)
            state_diff = len(set(state_relation)) != 1
            changed = state_diff or (metadata_diff and not inherited)
            if not changed:
                triage = "match"
            else:
                gnu_obs = (gnu.state, None if inherited else gnu.signature)
                lld_obs = (lld.state, None if inherited else lld.signature)
                bald_obs = (bald.state, None if inherited else bald.signature)
                if gnu_obs == lld_obs != bald_obs:
                    triage = "consensus"
                elif gnu_obs == bald_obs != lld_obs:
                    triage = "lld-only"
                elif lld_obs == bald_obs != gnu_obs:
                    triage = "gnu-only"
                else:
                    triage = "split"
                mismatches.append((case, triage, gnu, lld, bald))
            if changed or args.all:
                marker = "*" if changed else "="
                print(
                    f"{marker}{case.name}\t{case.category}\t{case.validity}\t{triage}\t"
                    f"{gnu.state}\t{lld.state}\t{bald.state}\t{metadata}"
                )
        print(f"\n{len(cases)} cases, {len(mismatches)} three-way mismatches")
        for case, triage, gnu, lld, bald in mismatches:
            print(f"\n[{case.name}] triage: {triage}")
            print(f"[{case.name}] GNU: {gnu.stderr or '-'}")
            print(f"[{case.name}] LLD: {lld.stderr or '-'}")
            print(f"[{case.name}] Bald: {bald.stderr or '-'}")
            if not (gnu.signature == lld.signature == bald.signature):
                print(f"[{case.name}] GNU metadata:  {gnu.signature}")
                print(f"[{case.name}] LLD metadata:  {lld.signature}")
                print(f"[{case.name}] Bald metadata: {bald.signature}")
        if args.keep:
            print(f"\nfixtures kept at {work}")
        else:
            shutil.rmtree(work)
    except Exception:
        print(f"audit workspace retained after failure: {work}")
        raise


if __name__ == "__main__":
    main()
