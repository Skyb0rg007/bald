#!/usr/bin/env python3
"""Link a varied C/C++ corpus for Mach-O arm64 and x86-64 with Bald and check
every relocation with verify-macho-relocs.py; then corrupt one instruction
of an output and require the verifier to notice.

    scripts/test-verify-macho-relocs.py [BALD]

BALD defaults to target/debug/bald. Needs clang with Apple targets and
llvm-objdump-18; skips (exit 0) without them.
"""

import itertools
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFY = ROOT / "scripts" / "verify-macho-relocs.py"

SOURCES = {
    "calls.c": """
extern int helper(int);
extern int counter;
static const char *names[] = {"zero", "one", "two", "three"};
int table(int x) {
    switch (x) { case 0: return 7; case 1: return 11; case 2: return 13; case 3: return 17;
                 case 4: return 19; case 5: return 23; default: return names[x & 3][0]; }
}
int main(void) { counter += helper(3); return table(counter) + (int)(long)names[1]; }
""",
    "helper.c": """
int counter = 1;
static int scratch[64];
__attribute__((weak)) int weak_value = 5;
double scale = 2.5;
int helper(int x) { scratch[x & 63] += x; return x * (int)scale + weak_value + scratch[1]; }
""",
    "weak2.c": """
__attribute__((weak)) int weak_value = 6;
__attribute__((weak)) int shared_weak(int x) { return x + 2; }
int use_weak(int x) { return shared_weak(x) + weak_value; }
""",
    "weak3.c": """
__attribute__((weak)) int shared_weak(int x) { return x + 2; }
int use_weak_again(int x) { return shared_weak(x) * 3; }
""",
    "tls.c": """
__thread int tls_value = 3;
__thread long tls_zero;
extern __thread int tls_elsewhere;
int tls_sum(void) { return tls_value + (int)tls_zero + tls_elsewhere; }
""",
    "tls2.c": "__thread int tls_elsewhere = 9;\n",
    "literals.c": """
typedef float v4 __attribute__((vector_size(16)));
double halve(double x) { return x * 0.5 + 3.25; }
float third(float x) { return x / 3.0f + 1.5f; }
v4 lanes(v4 x) { v4 k = {1.5f, 2.5f, 3.5f, 4.5f}; return x * k; }
const char *greet(int i) { return i ? "hello, world" : "goodbye"; }
""",
    "pointers.c": """
extern int counter;
extern int helper(int);
int numbers[16] = {1, 2, 3, 4};
int *middle = &numbers[5];
int *past = &numbers[16];
int (*callbacks[])(int) = {helper, helper};
const int *const_ptr = &counter;
struct pair { const char *name; int *value; } pairs[] = {{"a", &numbers[1]}, {"b", &counter}};
int sum_pairs(void) { return *pairs[0].value + *pairs[1].value + *middle; }
""",
    "common.c": "int tentative_a; int tentative_b[32];\nint touch(void) { return tentative_a + tentative_b[3]; }\n",
    "objects.cpp": """
struct Base { virtual ~Base() {} virtual int get() const { return 1; } };
struct Derived : Base { int value; explicit Derived(int v) : value(v) {} int get() const override { return value; } };
template <typename T> T twice(T x) { return x + x; }
static Derived global_object(4);
int use_objects(int x) {
    Base *b = x ? static_cast<Base *>(&global_object) : nullptr;
    return twice(b ? b->get() : 0) + twice<long>(x);
}
int thrower(int x) { if (x > 3) throw x; return x; }
int catcher(int x) { try { return thrower(x); } catch (int y) { return -y; } }
""",
}
TARGETS = {"arm64": "arm64-apple-macos11", "x86_64": "x86_64-apple-macos11"}
OPTIONS = ([], ["-dead_strip"], ["--icf=all"], ["-O1"])


def main():
    bald = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "target" / "debug" / "bald"
    if not shutil.which("clang") or not shutil.which("llvm-objdump-18"):
        print("test-verify-macho-relocs: skipped (needs clang and llvm-objdump-18)")
        return 0
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, text in SOURCES.items():
            (tmp / name).write_text(text)
        for (arch, triple), level, version, options in itertools.product(
                TARGETS.items(), ("-O0", "-O2"), ("11.0", "13.0"), OPTIONS):
            objects = []
            for name in SOURCES:
                out = tmp / f"{arch}{level}-{Path(name).stem}.o"
                if not out.exists():
                    flags = ["-fcommon"] if name == "common.c" else []
                    if name.endswith(".cpp"):
                        flags += ["-fexceptions"]
                    subprocess.run(["clang", f"--target={triple}", "-c", level, "-g", "-w", *flags,
                                    str(tmp / name), "-o", str(out)], check=True)
                objects.append(out)
            tag = f"{arch}{level}-{version}-{''.join(options).strip('-')}"
            image, link_map = tmp / f"{tag}.dylib", tmp / f"{tag}.map"
            link = subprocess.run(
                [str(bald), "--no-fork", "-arch", arch, "-platform_version", "macos", version, version,
                 "-dylib", "-undefined", "dynamic_lookup", *options, "-map", str(link_map),
                 "-o", str(image), *map(str, objects)],
                capture_output=True, text=True, env={"BALD_CACHE": "0", "PATH": "/usr/bin:/bin"})
            if link.returncode:
                print(f"{tag}: link failed\n{link.stderr}")
                failures += 1
                continue
            check = subprocess.run([sys.executable, str(VERIFY), str(image), str(link_map)],
                                   capture_output=True, text=True)
            checked = sum(int(line.split()[0]) for line in check.stdout.splitlines()
                          if line.strip().endswith(" ok"))
            if check.returncode or checked < 20:
                print(f"{tag}: {checked} relocations checked\n{check.stdout}{check.stderr}")
                failures += 1
        # The verifier must notice a wrong branch.
        image, link_map = tmp / "arm64-O0-13.0-.dylib", tmp / "arm64-O0-13.0-.map"
        data = bytearray(image.read_bytes())
        listing = subprocess.run(["llvm-objdump-18", "--macho", "-d", "--no-show-raw-insn", str(image)],
                                 capture_output=True, text=True, check=True).stdout
        branch = next(int(line.split(":")[0], 16) for line in listing.splitlines()
                      if "\tbl\t" in line)
        text = next(line for line in subprocess.run(
            ["llvm-objdump-18", "--macho", "--section-headers", str(image)],
            capture_output=True, text=True, check=True).stdout.splitlines() if " __text " in line)
        text_addr = int(text.split()[3], 16)
        file_offset = int.from_bytes(data[0:0], "little")  # replaced below
        segment = subprocess.run(["llvm-objdump-18", "--macho", "--private-headers", str(image)],
                                 capture_output=True, text=True, check=True).stdout
        section = segment[segment.index("sectname __text"):]
        file_offset = int(section.split("offset ")[1].split()[0]) + branch - text_addr
        word = int.from_bytes(data[file_offset:file_offset + 4], "little")
        data[file_offset:file_offset + 4] = (word + 1).to_bytes(4, "little")
        corrupt = tmp / "corrupt.dylib"
        corrupt.write_bytes(data)
        check = subprocess.run([sys.executable, str(VERIFY), str(corrupt), str(link_map)],
                               capture_output=True, text=True)
        if check.returncode == 0 or "BRANCH26 WRONG" not in check.stdout:
            print(f"the verifier missed a corrupted branch:\n{check.stdout}")
            failures += 1
    print("test-verify-macho-relocs:", "OK" if not failures else f"{failures} FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
