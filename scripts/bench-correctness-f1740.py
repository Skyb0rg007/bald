#!/usr/bin/env python3
"""Matched Callgrind controls for F1740-F1746; require identical ELF bytes."""

import argparse
import hashlib
import json
import os
import re
import statistics
import subprocess
import tempfile
from pathlib import Path

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("baseline", type=Path)
p.add_argument("candidate", type=Path)
p.add_argument("--output", type=Path, required=True)
p.add_argument("--case", help="comma-separated control names")
a = p.parse_args()
binaries = [a.baseline.resolve(), a.candidate.resolve()]
env = dict(os.environ, BALD_CACHE="off", RAYON_NUM_THREADS="1")
report = {
    "profile": "ci-test (release optimization, no LTO)",
    "counter": "Callgrind Ir",
    "output_mode": "fresh",
    "binary_sha256": [hashlib.sha256(b.read_bytes()).hexdigest() for b in binaries],
    "cases": {},
}
with tempfile.TemporaryDirectory(prefix="bald-f1740-perf-") as directory:
    root = Path(directory)
    commands = []
    for arm, binary in enumerate(binaries):
        folder = root / f"bin{arm}"
        folder.mkdir()
        command = folder / "ld"
        command.symlink_to(binary)
        commands.append(command)

    def run(argv):
        result = subprocess.run(
            list(map(str, argv)),
            check=False,
            cwd=root,
            env=env,
            capture_output=True,
            timeout=120,
        )
        assert result.returncode == 0, (argv, result.stderr.decode(errors="replace"))
        return result

    (root / "a.s").write_text(
        ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n.bss\n.zero 8\n"
    )
    run(["as", "a.s", "-o", "a.o"])
    (root / "a.ld").write_text(
        "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }"
    )
    (root / "a.c").write_text("int a2(void){return 2;}")
    run(["gcc", "-shared", "-fPIC", "a.c", "-Wl,-soname=libA.so", "-o", "libA.so"])
    (root / "b.c").write_text("int a2(void); int b(void){return a2();}")
    run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "b.c",
            "-L.",
            "-lA",
            "-Wl,-soname=libB.so",
            "-Wl,-rpath,$ORIGIN",
            "-o",
            "libB.so",
        ]
    )
    (root / "weak.s").write_text(
        ".globl _start\n.text\n_start: call b\nret\n.data\n"
        + "".join(f".weak w{i}\n.quad w{i}\n" for i in range(256))
    )
    run(["as", "weak.s", "-o", "weak.o"])
    cases = {
        "script-gnu": ["-T", "a.ld", "a.o"],
        "script-lld": ["-flavor", "gnu", "-T", "a.ld", "a.o"],
        "indirect-dso-weak-guard": [
            "-no-pie",
            "weak.o",
            "-L.",
            "-lB",
            "-rpath",
            str(root),
        ],
    }
    for name, flags in cases.items():
        if a.case and name not in a.case.split(","):
            continue
        flavor = flags[:2] if flags[:1] == ["-flavor"] else []
        options = flags[len(flavor) :]
        counts = [[], []]
        expected = None
        for sample in range(3):
            for arm in [0, 1] if sample % 2 == 0 else [1, 0]:
                counter = root / "counter"
                (root / "out").unlink(missing_ok=True)
                run(
                    [
                        "valgrind",
                        "--tool=callgrind",
                        "--collect-jumps=no",
                        "--callgrind-out-file=" + str(counter),
                        commands[arm],
                        *flavor,
                        "--no-fork",
                        "--threads=1",
                        *options,
                        "-o",
                        "out",
                    ]
                )
                output = (root / "out").read_bytes()
                if expected is None:
                    expected = output
                assert output == expected, (name, arm, "output changed")
                counts[arm].append(
                    int(
                        re.search(
                            r"^summary: (\d+)", counter.read_text(), re.MULTILINE
                        )[1]
                    )
                )
        medians = list(map(statistics.median, counts))
        change = 100 * (medians[1] / medians[0] - 1)
        report["cases"][name] = {"instructions": counts, "change_percent": change}
        print(name, f"{change:+.3f}%")
a.output.write_text(json.dumps(report, indent=2) + "\n")
assert all(case["change_percent"] <= 1 for case in report["cases"].values()), report
