#!/usr/bin/env python3
"""F1745-F1746: indirect weak imports and default-version identity."""

import os
import pathlib
import subprocess
import sys
import tempfile

B = pathlib.Path(sys.argv[1]).resolve()


def run(a, ok=True):
    p = subprocess.run(
        list(map(str, a)),
        check=False,
        capture_output=True,
        env=dict(os.environ, BALD_CACHE="off"),
    )
    assert (p.returncode == 0) == ok, (a, p.stderr.decode())
    return p.stdout.decode()


with tempfile.TemporaryDirectory() as d:
    r = pathlib.Path(d)
    (r / "ld").symlink_to(B)

    def c(name, src, flags=()):
        p = r / (name + ".c")
        p.write_text(src)
        run(["gcc", *flags, "-c", p, "-o", r / (name + ".o")])
        return r / (name + ".o")

    a = c(
        "a", "int a2(void){return 2;} int f2(void){return 17;} int wdata=19;", ["-fPIC"]
    )
    run(["gcc", "-shared", a, "-Wl,-soname=libA.so", "-o", r / "libA.so"])
    b = c("b", "int a2(void); int b(void){return a2()-2;}", ["-fPIC"])
    run(
        [
            "gcc",
            "-shared",
            b,
            "-L" + str(r),
            "-lA",
            "-Wl,-soname=libB.so",
            "-Wl,-rpath,$ORIGIN",
            "-o",
            r / "libB.so",
        ]
    )
    m = c(
        "m",
        "extern int f2(void) __attribute__((weak)); extern int wdata __attribute__((weak)); int b(void); int main(void){return b() || !f2 || f2()!=17 || !&wdata || wdata!=19;}",
        ["-fno-pic"],
    )
    run(
        [
            "gcc",
            "-B" + str(r) + "/",
            "-no-pie",
            m,
            "-L" + str(r),
            "-lB",
            "-Wl,-rpath," + str(r),
            "-o",
            r / "out",
        ]
    )
    run([r / "out"])
    dynamic = run(["readelf", "-dW", r / "out"])
    assert "Shared library: [libA.so]" not in dynamic, dynamic
    print("F1745 weak function/data and indirect dependency pass")
    dropped = c(
        "dropped",
        "extern int f2(void) __attribute__((weak)); int main(void){return f2!=0;}",
        ["-fno-pic"],
    )
    run(
        [
            "gcc",
            "-B" + str(r) + "/",
            "-no-pie",
            dropped,
            "-L" + str(r),
            "-Wl,--as-needed",
            "-lB",
            "-Wl,-rpath," + str(r),
            "-o",
            r / "dropped",
        ]
    )
    run([r / "dropped"])
    strong = c(
        "strong",
        "int f2(void); int b(void); int main(void){return b()+f2();}",
        ["-fno-pic"],
    )
    run(
        [
            "gcc",
            "-B" + str(r) + "/",
            "-no-pie",
            strong,
            "-L" + str(r),
            "-lB",
            "-Wl,-rpath," + str(r),
            "-o",
            r / "strong",
        ],
        False,
    )
    middle = c("middle", "int a2(void); int mid(void){return a2();}", ["-fPIC"])
    run(
        [
            "gcc",
            "-shared",
            middle,
            "-L" + str(r),
            "-lA",
            "-Wl,-soname=libMiddle.so",
            "-Wl,-rpath,$ORIGIN",
            "-o",
            r / "libMiddle.so",
        ]
    )
    top = c("top", "int mid(void); int top(void){return mid()-2;}", ["-fPIC"])
    run(
        [
            "gcc",
            "-shared",
            top,
            "-L" + str(r),
            "-lMiddle",
            "-Wl,-soname=libTop.so",
            "-Wl,-rpath,$ORIGIN",
            "-o",
            r / "libTop.so",
        ]
    )
    deep = c(
        "deep",
        "extern int f2(void) __attribute__((weak)); int top(void); int main(void){return top() || !f2 || f2()!=17;}",
        ["-fno-pic"],
    )
    run(
        [
            "gcc",
            "-B" + str(r) + "/",
            "-no-pie",
            deep,
            "-L" + str(r),
            "-lTop",
            "-Wl,-rpath," + str(r),
            "-o",
            r / "deep",
        ]
    )
    run([r / "deep"])
    l = c("l", "int f0(void){return 17;} void *lf0(void){return (void*)f0;}", ["-fPIC"])
    (r / "v").write_text("VC { global: f0; lf0; local: *; };")
    run(
        [
            "gcc",
            "-shared",
            l,
            "-Wl,--version-script=" + str(r / "v"),
            "-Wl,-soname=libl.so",
            "-o",
            r / "libl.so",
        ]
    )
    for weak in ["", "__attribute__((weak))"]:
        m = c(
            "m",
            'extern int f0_atVC(void); __asm__(".symver f0_atVC,f0@VC"); extern int f0(void) '
            + weak
            + "; void *lf0(void); int main(void){return (void*)f0_atVC!=(void*)f0 || (void*)f0!=lf0();}",
            ["-fno-pic"],
        )
        run(
            [
                "gcc",
                "-B" + str(r) + "/",
                "-no-pie",
                m,
                "-L" + str(r),
                "-ll",
                "-Wl,-rpath," + str(r),
                "-o",
                r / "out",
            ]
        )
        run([r / "out"])
        syms = run(["readelf", "--dyn-syms", "-W", r / "out"])
        assert sum(" f0@VC" in x for x in syms.splitlines()) == 1, syms
    print("F1746 canonical PLT equality and stronger binding pass")
    tls = c("tls", "__thread int t1=19;", ["-fPIC"])
    (r / "tv").write_text("VB { global: t1; local: *; };")
    run(
        [
            "gcc",
            "-shared",
            tls,
            "-Wl,--version-script=" + str(r / "tv"),
            "-Wl,-soname=libtls.so",
            "-o",
            r / "libtls.so",
        ]
    )
    m = c(
        "tm",
        'extern __thread int t1_atVB; __asm__(".symver t1_atVB,t1@VB"); extern __thread int t1; int main(void){return &t1_atVB!=&t1 || t1!=19;}',
        ["-fPIC"],
    )
    run(
        [
            "gcc",
            "-B" + str(r) + "/",
            "-no-pie",
            m,
            "-L" + str(r),
            "-ltls",
            "-Wl,-rpath," + str(r),
            "-o",
            r / "tlsout",
        ]
    )
    run([r / "tlsout"])
    relocs = run(["readelf", "-rW", r / "tlsout"])
    assert (
        sum("R_X86_64_TPOFF64" in row and "t1@VB" in row for row in relocs.splitlines())
        == 1
    ), relocs
    print("F1746 TLS references share one GOT relocation")
