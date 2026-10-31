#!/usr/bin/env python3
"""Native x86-64 regressions for correctness backlog F1747–F1753.

Usage: python3 scripts/test-linker-assignment-versions.py /path/to/bald [--lld] [--no-pie]
Requires GCC and readelf. Fails on compilation, execution, or metadata mismatch.
"""

import os
import pathlib
import subprocess
import sys
import tempfile

bald = str(pathlib.Path(sys.argv[1]).resolve())
pie = "--no-pie" not in sys.argv[2:]
temporary = tempfile.TemporaryDirectory(prefix="bald-assignments-")
d = temporary.name
os.chdir(d)
lld = "--lld" in sys.argv[2:]
pathlib.Path("ld.lld" if lld else "ld").symlink_to(bald)


def run(*args):
    p = subprocess.run(args, text=True, capture_output=True)
    assert p.returncode == 0, (args, p.stderr)
    return p.stdout


def src(name, text):
    pathlib.Path(name).write_text(text)


def obj(name, text):
    src(name + ".c", text)
    run("gcc", "-c", "-fPIE" if pie else "-fno-pic", name + ".c", "-o", name + ".o")


def lib(text, ver=None):
    src("l.c", text)
    args = ["gcc", "-shared", "-fPIC", "l.c", "-o", "libl.so"]
    if ver:
        src("v.map", ver)
        args += ["-Wl,--version-script=v.map"]
    run(*args)


def link(*args):
    run(
        "gcc",
        "-B" + d + "/",
        *(["-fuse-ld=lld"] if lld else []),
        "-pie" if pie else "-no-pie",
        "m.o",
        "-L.",
        "-Wl,--no-as-needed",
        "-ll",
        "-Wl,-rpath," + d,
        *args,
        "-o",
        "a",
    )


lib(
    "extern int f0(void) __attribute__((weak)); int rep(void){return f0?f0():-1;} int v=3;",
    "VB {global: rep; v; local:*;};",
)
obj(
    "m",
    'extern int vv; __asm__(".symver vv,v@VB"); int rep(void); int g(void){return 55;} int main(){return rep()!=55 || vv!=3;}',
)
link("-Wl,--defsym=f0=g")
run("./a")
print("F1747 pass")
if not lld:
    lib("int f0(void){return 45;} int keep(void){return 0;}")
    obj(
        "m",
        "extern int f0(void) __attribute__((weak)); int keep(void); int f3(void); int main(){return f0()!=45 || f3()!=45 || keep();}",
    )
    link("-Wl,--defsym=f3=f0")
    run("./a")
    assert any(
        "WEAK" in x and "UND" in x
        for x in run("readelf", "-sW", "a").splitlines()
        if x.rstrip().endswith(" f0")
    )
    print("F1748 defsym pass")
    obj(
        "m",
        "extern int f0(void) __attribute__((weak)); int keep(void); int f2(void); int main(){return f0()!=45 || f2()!=45 || keep();}",
    )
    src("s.lds", "PROVIDE(f2 = f0);")
    link("s.lds")
    run("./a")
    print("F1748 script pass")
lib("int f1(void){return 45;}", "VC {global: f1; local:*;};")
obj(
    "m",
    'extern int fv(void); __asm__(".symver fv,f1@VC"); int g(void){return 99;} int main(){return fv()!=99;}',
)
src("s.lds", "PROVIDE(f1 = g);")
link("s.lds")
run("./a")
print("F1749 pass")
link("-Wl,--defsym=f1=g")
run("./a")
print("F1750 pass")
obj(
    "m",
    'extern int fv(void); __asm__(".symver fv,f1@VC"); __attribute__((visibility("hidden"))) int f1(void){return 99;} int main(){return fv()!=45;}',
)
link()
run("./a")
print("F1751 pass")
lib(
    "int f0(void){return 10;} int rep(void){return f0();}",
    "VC {global: f0; rep; local:*;};",
)
obj(
    "m",
    "int rep(void); int g(void){return 99;} int main(){return rep()!="
    + ("99" if lld else "10")
    + ";}",
)
link("-Wl,--defsym=f0=g")
run("./a")
print("F1752 defsym pass")
src("s.lds", "f0 = g;")
link("s.lds")
run("./a")
print("F1752 script pass")
if not lld:
    lib("int f0(void){volatile int x=10; x+=3; x*=7; return x;} int d1=1;")
    expected_size = next(
        x.split()[2]
        for x in run("readelf", "-sW", "libl.so").splitlines()
        if x.endswith(" f0")
    )
    obj("m", "int main(){return 0;}")
    link("-Wl,--defsym=f0=main", "-Wl,-E")
    symbols = run("readelf", "-sW", "a")
    rows = [x.split() for x in symbols.splitlines() if x.endswith(" f0")]
    assert len(rows) == 2, rows
    assert all(
        x.split()[2] == expected_size for x in symbols.splitlines() if x.endswith(" f0")
    )
    print("F1753 function pass")
    src("s.lds", "d1 = 0x1234;")
    link("s.lds", "-Wl,-E")
    rows = [
        x.split() for x in run("readelf", "-sW", "a").splitlines() if x.endswith(" d1")
    ]
    assert len(rows) == 2 and all(
        x[2] == "4" and x[3] == "OBJECT" and x[6] == "ABS" for x in rows
    ), rows
    print("F1753 object pass")
temporary.cleanup()
