# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Execute PC-capture edits against scratch links; optionally prove the old bug."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_support import load_script

audit = load_script("test-incremental-fallbacks.py")
base = Path(tempfile.mkdtemp(prefix="bald-pc-capture-runtime-"))
binary = Path(sys.argv[1]).resolve()
results = []
for arch, kind, body in [
    (
        "x86_64",
        "stack",
        "call 1f\n1: movq (%rsp),%rax\naddq $8,%rsp\nsubq $5,%rax\nretq",
    ),
    ("x86_64", "delayed-stack", "call 1f\n1: .rept 64\nnop\n.endr\nmovq (%rsp),%rax\naddq $8,%rsp\nsubq $5,%rax\nretq"),
    ("x86_64", "relocated", "leaq _helper(%rip),%rax\nretq"),
    ("arm64", "page", "adrp x0,0\nret"),
    ("arm64", "spilled-lr", "stp x29,x30,[sp,#-16]!\nbl 1f\n1: nop\nsub x0,x30,#8\nldp x29,x30,[sp],#16\nret"),
    ("arm64", "lr", "mov x9,x30\nbl 1f\n1: sub x0,x30,#8\nmov x30,x9\nret"),
]:
    d = base / (binary.name + "-" + kind)
    d.mkdir(exist_ok=True)

    def cmd(args, fresh=False):
        p = subprocess.run(
            [str(a) for a in args],
            cwd=d,
            env={**os.environ, "BALD_CACHE": "0" if fresh else str(d / "cache")},
            capture_output=True,
        )
        assert p.returncode == 0, p.stderr.decode()
        return p.stderr.decode()

    def compile(name, text):
        (d / (name + ".s")).write_text(text)
        cmd(
            [
                "clang",
                "-target",
                arch + "-apple-macos11",
                "-c",
                name + ".s",
                "-o",
                name + ".o",
            ]
        )

    compile(
        "anchor",
        ".text\n.globl _anchor\n_anchor: ret\n.space 65536\n.subsections_via_symbols\n",
    )
    caller = (
        "subq $8,%rsp\ncall _helper\naddq $8,%rsp\ncmpq _ptr(%rip),%rax\nsetne %al\nmovzbl %al,%eax\nretq"
        if arch == "x86_64"
        else "stp x29,x30,[sp,#-16]!\nbl _helper\nadrp x1,_ptr@PAGE\nldr x1,[x1,_ptr@PAGEOFF]\n"
        + ("lsr x0,x0,#12\nlsr x1,x1,#12\n" if kind == "page" else "")
        + "cmp x0,x1\ncset w0,ne\nldp x29,x30,[sp],#16\nret"
    )
    compile(
        "caller",
        ".text\n.globl _entry\n_entry:\n"
        + caller
        + "\n.data\n.globl _ptr\n_ptr: .quad _helper\n.subsections_via_symbols\n",
    )
    args = [
        binary,
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "-dylib",
        "-arch",
        arch,
        "-platform_version",
        "macos",
        "11",
        "11",
        "-install_name",
        "/capture",
        "-no_fixup_chains",
        "helper.o",
        "anchor.o",
        "caller.o",
    ]
    steps = []
    for n in [128, 16384, 32768, 128]:
        compile(
            "helper",
            ".text\n.globl _helper\n.private_extern _helper\n_helper:\n"
            + body
            + "\n.space "
            + str(n)
            + "-(.-_helper),0\n.subsections_via_symbols\n",
        )
        log = cmd([*args, "-o", "out"])
        cmd([*args, "-o", "fresh"], True)
        target = audit.Target(kind, "macho", "", arch)
        got = audit.native_run(d / "out", target, "llvm-nm")
        expected = audit.native_run(d / "fresh", target, "llvm-nm")
        steps.append(
            {"size": n, "cached": got, "fresh": expected, "patch": "patch-link:" in log}
        )
    results.append({"arch": arch, "capture": kind, "steps": steps})
print(json.dumps(results, indent=2))

if "--expect-mismatch" in sys.argv:
    assert all(any(s["cached"] != s["fresh"] for s in r["steps"]) for r in results)
else:
    assert all(s["cached"] == s["fresh"] == 0 for r in results for s in r["steps"])
