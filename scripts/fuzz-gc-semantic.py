#!/usr/bin/env python3
"""Differentially fuzz valid --gc-sections reachability graphs.

Each case generates one function section per node, randomized strong and weak
relocation edges, an archive subset, and roots supplied by the entry point,
-u, SHF_GNU_RETAIN, .init_array, and __start/__stop section encapsulation.
An independent model computes archive extraction and the live-section closure;
GNU ld validates that model before bald is compared and both outputs execute.

Usage: python3 scripts/fuzz-gc-semantic.py [seconds] [random-seed] [--bald PATH]
"""

import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, candidate=False, timeout=10):
    try:
        return subprocess.run(
            [str(x) for x in cmd],
            cwd=cwd,
            env=dict(os.environ, BALD_CACHE="0") if candidate else None,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        error = Finding if candidate else HarnessError
        raise error(f"hang: {' '.join(str(x) for x in cmd)}") from exc


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, text):
    Path(path).write_text(text, encoding="utf-8")


def assemble(case, stem, source):
    write(case / f"{stem}.s", source)
    result = run(["cc", "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
    require_success(result, f"assembling {stem}")


def node_source(index, edges, retain):
    flags = "axR" if retain else "ax"
    lines = [
        f'.section .text.node_{index},"{flags}",@progbits',
        f".globl node_{index}",
        f".type node_{index}, @function",
        f"node_{index}:",
        f"  mov ${index + 1}, %eax",
        "  ret",
        f".size node_{index}, .-node_{index}",
    ]
    bridges = []
    for ordinal, (target, weak, local_bridge) in enumerate(edges):
        if weak:
            lines.append(f".weak node_{target}")
        if local_bridge:
            lines.append(f".quad .Lbridge_{index}_{ordinal}")
            bridges.extend(
                (
                    f'.section bridge_{index}_{ordinal},"a",@progbits',
                    f".Lbridge_{index}_{ordinal}:",
                    f".quad node_{target}",
                )
            )
        else:
            lines.append(f".quad node_{target}")
    lines.extend(bridges)
    return "\n".join(lines) + "\n"


def entry_source(roots, registry):
    lines = [
        ".text",
        ".globl _start",
        ".type _start, @function",
        "_start:",
        "  xor %ebx, %ebx",
    ]
    for root in roots:
        lines.extend((f"  call node_{root}", "  add %eax, %ebx"))
    if registry:
        # Merely naming both encapsulation symbols is enough to root every
        # allocatable input section named `registry`. Keep the arithmetic live
        # without changing the exit oracle.
        lines.extend(
            (
                "  lea __start_registry(%rip), %rax",
                "  lea __stop_registry(%rip), %rcx",
                "  sub %rax, %rcx",
                "  and $0, %ecx",
                "  add %ecx, %ebx",
            )
        )
    lines.extend(
        (
            "  mov %ebx, %edi",
            "  mov $60, %eax",
            "  syscall",
            ".size _start, .-_start",
        )
    )
    return "\n".join(lines) + "\n"


def closure(roots, edges, loaded):
    live = set(roots) & loaded
    pending = list(live)
    while pending:
        source = pending.pop()
        for target, _weak, _local_bridge in edges[source]:
            if target in loaded and target not in live:
                live.add(target)
                pending.append(target)
    return live


def model_loaded(direct, archived, edges, strong_roots):
    loaded = set(direct)
    pending = list(direct)
    requested = set(strong_roots)
    while True:
        for source in pending:
            requested.update(target for target, weak, _bridge in edges[source] if not weak)
        new = (requested & archived) - loaded
        if not new:
            return loaded
        loaded.update(new)
        pending = list(new)


def defined_nodes(path, case, *, candidate=False):
    result = run(
        ["nm", "--defined-only", "--format=posix", path],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"reading symbols from {Path(path).name}", candidate=candidate)
    nodes = set()
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        match = re.match(r"node_(\d+)\s", line)
        if match:
            nodes.add(int(match.group(1)))
    return nodes


def bridge_sections(path, case, *, candidate=False):
    result = run(["readelf", "-SW", path], cwd=case, candidate=candidate)
    require_success(result, f"reading sections from {Path(path).name}", candidate=candidate)
    return set(
        re.findall(
            r"\]\s+(bridge_\d+_\d+)\s+",
            result.stdout.decode("utf-8", "replace"),
        )
    )


def execute(path, case, *, candidate=False):
    result = run([path], cwd=case, candidate=candidate)
    if result.returncode < 0:
        error = Finding if candidate else HarnessError
        raise error(f"{Path(path).name} died from signal {-result.returncode}")
    return result.returncode


def generate(case, rng):
    count = rng.randint(6, 18)
    edges = []
    for source in range(count):
        choices = [target for target in range(count) if target != source]
        rng.shuffle(choices)
        row = []
        for target in choices[: rng.randint(0, min(4, len(choices)))]:
            row.append((target, rng.random() < 0.25, rng.random() < 0.35))
        edges.append(row)

    archived = {index for index in range(count) if rng.random() < 0.35}
    if len(archived) == count:
        archived.remove(rng.randrange(count))
    direct = set(range(count)) - archived

    entry_roots = set(rng.sample(range(count), rng.randint(1, min(3, count))))
    forced = {index for index in range(count) if rng.random() < 0.12}
    retained = {index for index in direct if rng.random() < 0.12}
    init_roots = {index for index in range(count) if rng.random() < 0.10}
    registry_roots = {index for index in range(count) if rng.random() < 0.10}
    if rng.random() < 0.35:
        registry_roots.clear()

    # Entry, init-array, and registry companion objects carry strong undefined
    # references and can therefore extract archive members. SHF_GNU_RETAIN is
    # an input-section root but does not make an unselected archive member
    # appear, so retained nodes are deliberately chosen only from eager files.
    extraction_roots = entry_roots | forced | init_roots | registry_roots
    loaded = model_loaded(direct, archived, edges, extraction_roots)
    gc_roots = entry_roots | forced | retained | init_roots | registry_roots
    expected = closure(gc_roots, edges, loaded)
    expected_bridges = {
        f"bridge_{source}_{ordinal}"
        for source in expected
        for ordinal, (_target, _weak, local_bridge) in enumerate(edges[source])
        if local_bridge
    }

    for index in range(count):
        assemble(case, f"node-{index}", node_source(index, edges[index], index in retained))
    assemble(case, "entry", entry_source(sorted(entry_roots), bool(registry_roots)))
    companions = []
    if init_roots:
        source = []
        for order, target in enumerate(sorted(init_roots), 101):
            source.extend(
                (
                    f'.section .init_array.{order},"aw",@init_array',
                    f".quad node_{target}",
                )
            )
        assemble(case, "init-roots", "\n".join(source) + "\n")
        companions.append("init-roots.o")
    for ordinal, target in enumerate(sorted(registry_roots)):
        stem = f"registry-{ordinal}"
        assemble(
            case,
            stem,
            f'.section registry,"aw",@progbits\n.quad node_{target}\n',
        )
        companions.append(f"{stem}.o")

    archive_members = [f"node-{index}.o" for index in sorted(archived)]
    if archive_members:
        result = run(["ar", "rcs", "libnodes.a", *archive_members], cwd=case)
        require_success(result, "building graph archive")
    inputs = ["entry.o", *companions, *(f"node-{index}.o" for index in sorted(direct))]
    if archive_members:
        inputs.append("libnodes.a")
    forced_args = []
    for index in sorted(forced):
        if rng.random() < 0.5:
            forced_args.append(f"--undefined=node_{index}")
        else:
            forced_args.extend(("-u", f"node_{index}"))
    args = ["--gc-sections", "--build-id=none", "-e", "_start", *forced_args, *inputs]
    manifest = {
        "count": count,
        "edges": edges,
        "archived": sorted(archived),
        "direct": sorted(direct),
        "entry_roots": sorted(entry_roots),
        "forced": sorted(forced),
        "retained": sorted(retained),
        "init_roots": sorted(init_roots),
        "registry_roots": sorted(registry_roots),
        "loaded": sorted(loaded),
        "expected": sorted(expected),
        "expected_bridges": sorted(expected_bridges),
        "args": args,
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    expected_exit = sum(index + 1 for index in entry_roots) & 0xFF
    return args, expected, expected_bridges, expected_exit


def fuzz_case(case, bald, rng):
    args, expected, expected_bridges, expected_exit = generate(case, rng)
    reference = run(["ld", "-o", "gnu-program", *args], cwd=case)
    require_success(reference, "GNU graph link")
    gnu_nodes = defined_nodes("gnu-program", case)
    if gnu_nodes != expected:
        raise HarnessError(f"GNU live set {sorted(gnu_nodes)}, model {sorted(expected)}")
    gnu_bridges = bridge_sections("gnu-program", case)
    if gnu_bridges != expected_bridges:
        raise HarnessError(
            f"GNU bridge set {sorted(gnu_bridges)}, model {sorted(expected_bridges)}"
        )
    gnu_exit = execute(case / "gnu-program", case)
    if gnu_exit != expected_exit:
        raise HarnessError(f"GNU program returned {gnu_exit}, expected {expected_exit}")

    candidate = run(
        [bald, "--no-fork", "-o", "bald-program", *args],
        cwd=case,
        candidate=True,
    )
    require_success(candidate, "bald graph link", candidate=True)
    bald_nodes = defined_nodes("bald-program", case, candidate=True)
    if bald_nodes != gnu_nodes:
        raise Finding(f"live-set mismatch: GNU {sorted(gnu_nodes)}, bald {sorted(bald_nodes)}")
    bald_bridges = bridge_sections("bald-program", case, candidate=True)
    if bald_bridges != gnu_bridges:
        raise Finding(
            f"bridge-section mismatch: GNU {sorted(gnu_bridges)}, bald {sorted(bald_bridges)}"
        )
    bald_exit = execute(case / "bald-program", case, candidate=True)
    if bald_exit != gnu_exit:
        raise Finding(f"execution mismatch: GNU={gnu_exit}, bald={bald_exit}")


def parse_args(argv):
    budget = 60.0
    seed = 0
    bald = DEFAULT_BALD
    positional = []
    index = 1
    while index < len(argv):
        if argv[index] == "--bald":
            index += 1
            if index == len(argv):
                raise SystemExit("--bald requires a path")
            bald = Path(argv[index]).resolve()
        else:
            positional.append(argv[index])
        index += 1
    if positional:
        budget = float(positional[0])
    if len(positional) > 1:
        seed = int(positional[1])
    if len(positional) > 2:
        raise SystemExit(__doc__)
    return budget, seed, bald


def main():
    budget, seed, bald = parse_args(sys.argv)
    missing = [tool for tool in ("cc", "ar", "ld", "nm", "readelf") if not shutil.which(tool)]
    if missing:
        print("skipping semantic GC fuzzing: missing " + ", ".join(missing))
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic GC fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-gc-semantic-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz_case(case, bald, case_rng)
            except HarnessError as exc:
                target = failures / f"harness-{case_seed}"
                os.replace(case, target)
                print(f"harness error at case {cases}, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 2
            except Finding as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"finding-{case_seed}-{digest}"
                os.replace(case, target)
                print(f"[{cases}] finding, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 1
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    print(f"{cases} semantic GC reachability cases — clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
