#!/usr/bin/env python3
"""Matched Callgrind controls for the F1761–F1767 ELF fixes."""
import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile

binaries = [str(pathlib.Path(x).resolve()) for x in sys.argv[1:3]]
assert len(binaries) == 2
vg = os.environ.get("VALGRIND", "valgrind")
env = dict(os.environ, BALD_CACHE="0", RAYON_NUM_THREADS="1")
report = {}
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    pathlib.Path("in.s").write_text('.globl _start\n_start: ret\n.data\n.quad 1\n' + ''.join(f'.section .rodata.x{i},"a"\n.quad {i}\n' for i in range(1024)))
    subprocess.run(["as", "in.s", "-o", "in.o"], check=True)
    for mode, args in [("ld", []), ("ld.lld", []), ("ld", ["-r"]), ("ld.lld", ["-z", "now"]), ("ld.lld", ["--unique=.rodata.*"])]:
        counts = []
        for binary in binaries:
            link = pathlib.Path(mode)
            link.unlink(missing_ok=True)
            link.symlink_to(binary)
            samples = []
            for _ in range(3):
                subprocess.run([vg, "--tool=callgrind", "--callgrind-out-file=cg", str(pathlib.Path.cwd() / link), "in.o", "-o", "out", *args], check=True, env=env, capture_output=True)
                samples.append(int(next(line.split()[1] for line in pathlib.Path("cg").read_text().splitlines() if line.startswith("summary:"))))
            counts.append(statistics.median(samples))
        report[mode + ' ' + ' '.join(args)] = dict(baseline=counts[0], candidate=counts[1], percent=100 * (counts[1] / counts[0] - 1))
print(json.dumps(report, indent=2))
