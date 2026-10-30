#!/usr/bin/env python3
"""Paired ELF smoke benchmark: BASELINE CANDIDATE OUTPUT_DIRECTORY."""
import hashlib
import json
import os
import pathlib
import statistics
import subprocess
import sys
import time

root = pathlib.Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
binaries = {
    "baseline": pathlib.Path(sys.argv[1]).resolve(),
    "candidate": pathlib.Path(sys.argv[2]).resolve(),
}
objects = []
for i in range(64):
    source = root / f"{i}.s"
    source.write_text("\n".join(
        f'.section .text.f{i}_{j},"ax"\n.globl f{i}_{j}\nf{i}_{j}: ret\n'
        f".data\n.quad f{i}_{j}" for j in range(256)
    ) + "\n")
    out = source.with_suffix(".o")
    subprocess.run(["as", str(source), "-o", str(out)], check=True)
    objects.append(str(out))

env = dict(os.environ, BALD_CACHE="0")
results = {}
for mode in ["ld", "ld.lld"]:
    commands = {}
    for name, binary in binaries.items():
        directory = root / name
        directory.mkdir(exist_ok=True)
        tool = directory / mode
        if tool.exists() or tool.is_symlink():
            tool.unlink()
        tool.symlink_to(binary)
        commands[name] = [
            str(tool), "--threads=1", "--section-start=.data=0x800000",
            "-e", "f0_0", *objects,
            "-o", str(root / "out"),
        ]
    times = {name: [] for name in commands}
    for round_index in range(25):
        order = ["baseline", "candidate"]
        if round_index % 2:
            order.reverse()
        for name in order:
            start = time.perf_counter()
            subprocess.run(commands[name], env=env, check=True, capture_output=True)
            elapsed = time.perf_counter() - start
            if round_index >= 4:
                times[name].append(elapsed * 1000)
    medians = {name: statistics.median(values) for name, values in times.items()}
    results[mode] = {
        "median_ms": medians,
        "candidate_over_baseline": medians["candidate"] / medians["baseline"],
        "samples_ms": times,
    }

results["provenance"] = {
    name: {"binary": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
    for name, binary in binaries.items()
}
(root / "results.json").write_text(json.dumps(results, indent=2))
print(json.dumps({
    mode: {key: value for key, value in values.items() if key != "samples_ms"}
    for mode, values in results.items()
}, indent=2))
