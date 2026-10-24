#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Link a varied C corpus for COFF x64 and ARM64 and check every relocation
with verify-coff-relocs.py; then corrupt one call in an output and require
the verifier to notice.

    scripts/test-verify-coff-relocs.py [LINKER]

LINKER is Bald (default target/debug/bald, run through an `lld-link` name)
or a real `lld-link`, which checks the verifier itself. Needs clang with the
MSVC targets, llvm-lib, llvm-readobj and llvm-objdump; skips (exit 0) without them.
"""

import itertools
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

OBJDUMP = os.environ.get("LLVM_OBJDUMP") or shutil.which("llvm-objdump") or "llvm-objdump-18"
READOBJ = os.environ.get("LLVM_READOBJ") or shutil.which("llvm-readobj") or "llvm-readobj-18"
LIB = os.environ.get("LLVM_LIB") or shutil.which("llvm-lib") or "llvm-lib-18"

ROOT = Path(__file__).resolve().parent.parent
VERIFY = ROOT / "scripts" / "verify-coff-relocs.py"

SOURCES = {
    "calls.c": """
extern int helper(int);
extern int counter;
static const char *names[] = {"zero", "one", "two", "three"};
int table(int x) {
    switch (x) { case 0: return 7; case 1: return 11; case 2: return 13; case 3: return 17;
                 case 4: return 19; case 5: return 23; case 6: return 29; default: return names[x & 3][0]; }
}
int entry(void) { counter += helper(3); return table(counter) + (int)(long long)names[1]; }
""",
    "helper.c": """
int counter = 1;
static int scratch[64];
double scale = 2.5;
int helper(int x) { scratch[x & 63] += x; return x * (int)scale + scratch[1]; }
""",
    "pointers.c": """
extern int counter;
extern int helper(int);
int numbers[16] = {1, 2, 3, 4};
int *middle = &numbers[5];
int *past = &numbers[16];
int (*callbacks[])(int) = {helper, helper};
struct pair { const char *name; int *value; } pairs[] = {{"a", &numbers[1]}, {"b", &counter}};
int sum_pairs(void) { return *pairs[0].value + *pairs[1].value + *middle + callbacks[1](2); }
""",
    "tls.c": """
__declspec(thread) int tls_value = 3;
__declspec(thread) long long tls_zero;
int tls_sum(void) { return tls_value + (int)tls_zero; }
""",
    "comdat1.c": """
__declspec(selectany) int shared_data = 4;
static inline int shared_fn(int x) { return x + 2; }
int use_shared1(int x) { return shared_fn(x) + shared_data; }
""",
    "comdat2.c": """
__declspec(selectany) int shared_data = 4;
int use_shared2(int x) { return shared_data * x; }
""",
    "weak.c": """
__attribute__((weak)) int weak_fn(int x) { return x + 9; }
int use_weak(int x) { return weak_fn(x); }
""",
    "imports.c": """
__declspec(dllimport) extern int imp_data;
extern int imp_fn(int);
int use_imports(int x) { return imp_fn(x) + imp_data; }
""",
    "runtime.c": "unsigned int _tls_index;\nint _fltused;\n",
}
DEF = "LIBRARY ext.dll\nEXPORTS\nimp_fn\nimp_data DATA\n"
TARGETS = {"x64": "x86_64-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}
OPTIONS = (["/opt:noref"], ["/opt:ref"], ["/opt:ref,icf"])
# The roots a DLL without an entry point keeps.
EXPORTS = ["entry", "sum_pairs", "tls_sum", "use_shared1", "use_shared2", "use_weak", "use_imports"]


def main():
    linker = Path(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] != "-v" else ROOT / "target" / "debug" / "bald"
    if not all(shutil.which(tool) for tool in ("clang", LIB, READOBJ, OBJDUMP)):
        print("test-verify-coff-relocs: skipped (needs clang, llvm-lib, llvm-readobj and llvm-objdump)")
        return 0
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        command = tmp / "lld-link"
        command.symlink_to(linker.resolve())
        for name, text in SOURCES.items():
            (tmp / name).write_text(text)
        (tmp / "ext.def").write_text(DEF)
        for (machine, triple), level, options in itertools.product(TARGETS.items(), ("-O0", "-O2"),
                                                                   OPTIONS):
            objects = []
            for name in SOURCES:
                out = tmp / f"{machine}{level}-{Path(name).stem}.obj"
                if not out.exists():
                    subprocess.run(["clang", f"--target={triple}", "-c", level, "-w", "-ffunction-sections",
                                    "-fdata-sections", str(tmp / name), "-o", str(out)], check=True)
                objects.append(out)
            library = tmp / f"ext-{machine}.lib"
            if not library.exists():
                subprocess.run([LIB, f"/def:{tmp / 'ext.def'}", f"/machine:{machine}",
                                f"/out:{library}"], check=True, capture_output=True)
            tag = f"{machine}{level}{''.join(options).replace('/', '-').replace(':', '-')}"
            image, link_map = tmp / f"{tag}.dll", tmp / f"{tag}.map"
            link = subprocess.run(
                [str(command), "/nologo", "/dll", "/noentry", "/demangle:no", f"/machine:{machine}", *options,
                 *(f"/export:{name}" for name in EXPORTS),
                 f"/out:{image}", f"/lldmap:{link_map}", *map(str, objects), str(library)],
                capture_output=True, text=True, cwd=tmp,
                env={**os.environ, "BALD_CACHE": "0"})
            if link.returncode:
                print(f"{tag}: link failed\n{link.stderr}")
                failures += 1
                continue
            check = subprocess.run([sys.executable, str(VERIFY), str(image), str(link_map)],
                                   capture_output=True, text=True)
            checked = sum(int(line.split()[0]) for line in check.stdout.splitlines()
                          if line.strip().endswith(" ok"))
            if "-v" in sys.argv[2:]:
                print(tag, checked, "checked;", " ".join(l.strip() for l in check.stdout.splitlines() if "ok" not in l))
            if check.returncode or checked < 15:
                print(f"{tag}: {checked} relocations checked\n{check.stdout}{check.stderr}")
                failures += 1
        # The verifier must notice a call that lands one byte off.
        image, link_map = tmp / "x64-O0-opt-noref.dll", tmp / "x64-O0-opt-noref.map"
        if image.exists():
            data = bytearray(image.read_bytes())
            listing = subprocess.run([OBJDUMP, "-d", str(image)], capture_output=True,
                                     text=True, check=True).stdout
            call = next(line for line in listing.splitlines() if "\tcall" in line and "e8" in line)
            rva = int(call.split(":")[0].strip(), 16) - 0x180000000
            headers = subprocess.run([OBJDUMP, "-h", str(image)], capture_output=True,
                                     text=True, check=True).stdout
            text = next(line.split() for line in headers.splitlines() if " .text " in line)
            pe = int.from_bytes(data[0x3C:0x40], "little")
            sections = pe + 24 + int.from_bytes(data[pe + 20:pe + 22], "little")
            raw = next(int.from_bytes(data[h + 20:h + 24], "little") for h in
                       range(sections, sections + 40 * 16, 40) if data[h:h + 5] == b".text")
            text_rva = int(text[3], 16) - 0x180000000
            at = raw + rva - text_rva + 1
            data[at] = (data[at] + 1) & 0xFF
            corrupt = tmp / "corrupt.dll"
            corrupt.write_bytes(data)
            check = subprocess.run([sys.executable, str(VERIFY), str(corrupt), str(link_map)],
                                   capture_output=True, text=True)
            if check.returncode == 0 or "REL32 WRONG" not in check.stdout:
                print(f"the verifier missed a corrupted call:\n{check.stdout}")
                failures += 1
    print("test-verify-coff-relocs:", "OK" if not failures else f"{failures} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
