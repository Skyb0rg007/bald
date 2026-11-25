#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz valid --gc-sections reachability graphs.

Each case generates one function section per node, randomized strong and weak
relocation edges, an archive subset, and roots supplied by the entry point,
-u, SHF_GNU_RETAIN, .init_array, and __start/__stop section encapsulation.
An independent model computes archive extraction and the live-section closure;
GNU ld validates that model before bald is compared and both outputs execute.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode. In GNU mode GNU ld must reproduce the model and
Bald, as `ld.bfd`, must match GNU ld. In LLD mode Bald, as `ld.lld`, must match
LLD, whose rules for `__start_`/`__stop_` roots differ from GNU ld's.

Usage: uv run --script scripts/fuzz-gc-semantic.py [seconds] [random-seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import json
import re
import sys
from pathlib import Path

from fuzz_support import (
    make_argument_parser,
    make_runner,
    make_success_checker,
)
from fuzz_support import (
    write_text as write,
)
from fuzz_targets import (
    FREESTANDING,
    RUNTIME_C,
    asm_return,
    direct,
    reference_linker,
    run_target_cases,
    split_arguments,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=10)
require_success = make_success_checker(Finding, HarnessError)


def assemble(case, target, stem, source):
    write(case / f"{stem}.s", source + '.section .note.GNU-stack,"",@progbits\n')
    result = run([target.cc, "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
    require_success(result, f"assembling {stem}")


def node_source(index, edges, retain, arch):
    flags = "axR" if retain else "ax"
    lines = [
        f'.section .text.node_{index},"{flags}",@progbits',
        ".p2align 2",
        f".globl node_{index}",
        f".type node_{index}, @function",
        f"node_{index}:",
        asm_return(arch, index + 1).rstrip("\n"),
        f".size node_{index}, .-node_{index}",
        # The edges are data after the code: relocated, never executed.
        ".p2align 3",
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
    """`compute()` sums the entry roots' values. Merely naming both
    encapsulation symbols roots every allocatable `registry` section."""
    lines = [RUNTIME_C, *(f"unsigned int node_{root}(void);" for root in roots)]
    if registry:
        lines.append("extern char __start_registry[], __stop_registry[];")
    lines += ["u64 compute(void) {", "  u64 sum = 0;"]
    lines += [f"  sum += node_{root}();" for root in roots]
    if registry:
        # Keep both references without changing the result.
        lines.append('  __asm__ volatile("" :: "r"(__start_registry), "r"(__stop_registry));')
    lines += ["  return sum;", "}"]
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


def defined_nodes(target, path, case, *, candidate=False):
    result = run(
        [target.tool("nm"), "--defined-only", "--format=posix", path],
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


def bridge_sections(target, path, case, *, candidate=False):
    result = run([target.tool("readelf"), "-SW", path], cwd=case, candidate=candidate)
    require_success(result, f"reading sections from {Path(path).name}", candidate=candidate)
    return set(
        re.findall(
            r"\]\s+(bridge_\d+_\d+)\s+",
            result.stdout.decode("utf-8", "replace"),
        )
    )


def execute(target, path, case, *, candidate=False):
    """The sum the program reports."""
    result = run([*target.run, path], cwd=case, candidate=candidate)
    if result.returncode != 42 or len(result.stdout) != 8:
        error = Finding if candidate else HarnessError
        raise error(f"{Path(path).name} failed: exit {result.returncode}")
    return int.from_bytes(result.stdout, "little")


def generate(case, rng, arch, mode):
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
        assemble(case, arch, f"node-{index}",
                 node_source(index, edges[index], index in retained, arch))
    write(case / "entry.c", entry_source(sorted(entry_roots), bool(registry_roots)))
    require_success(
        run([arch.cc, "-O1", *FREESTANDING, "-fno-pic", "-c", "-o", "entry.o", "entry.c"],
            cwd=case),
        "compiling entry.c",
    )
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
        assemble(case, arch, "init-roots", "\n".join(source) + "\n")
        companions.append("init-roots.o")
    for ordinal, target in enumerate(sorted(registry_roots)):
        stem = f"registry-{ordinal}"
        assemble(
            case,
            arch,
            stem,
            f'.section registry,"aw",@progbits\n.quad node_{target}\n',
        )
        companions.append(f"{stem}.o")

    archive_members = [f"node-{index}.o" for index in sorted(archived)]
    if archive_members:
        result = run([arch.ar, "rcs", "libnodes.a", *archive_members], cwd=case)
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
        "arch": arch.name,
        "mode": mode,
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
    expected_sum = sum(index + 1 for index in entry_roots)
    return args, expected, expected_bridges, expected_sum


def observe(target, path, case, *, candidate=False):
    return (defined_nodes(target, path, case, candidate=candidate),
            bridge_sections(target, path, case, candidate=candidate),
            execute(target, case / path, case, candidate=candidate))


def fuzz_case(case, bald, rng, target, mode):
    args, expected, expected_bridges, expected_sum = generate(case, rng, target, mode)
    reference = direct(case, mode, reference_linker(target, mode), "reference")
    candidate = direct(case, mode, str(bald), "bald")
    result = run([reference, "-o", "ref-program", *args], cwd=case)
    if mode == "lld" and result.returncode != 0 and any(
            marker in result.stderr for marker in (b"__start_", b"__stop_")):
        # Default start-stop GC can collect every bracketed section. Compare
        # rejection too, rather than forcing GNU's retention policy.
        actual = run([candidate, "--no-fork", "-o", "bald-program", *args],
                     cwd=case, candidate=True)
        if actual.returncode == 0 or not any(
                marker in actual.stderr for marker in (b"__start_", b"__stop_")):
            raise Finding("LLD rejects collected start/stop markers but Bald does not")
        return
    require_success(result, "reference link")
    ref_nodes, ref_bridges, ref_sum = observe(target, "ref-program", case)
    if mode == "gnu":
        # GNU ld must follow the model before it is the reference.
        if ref_nodes != expected:
            raise HarnessError(f"GNU live set {sorted(ref_nodes)}, model {sorted(expected)}")
        if ref_bridges != expected_bridges:
            raise HarnessError(
                f"GNU bridge set {sorted(ref_bridges)}, model {sorted(expected_bridges)}")
        if ref_sum != expected_sum:
            raise HarnessError(f"GNU program computed {ref_sum}, expected {expected_sum}")
    require_success(
        run([candidate, "--no-fork", "-o", "bald-program", *args], cwd=case, candidate=True),
        "bald graph link", candidate=True)
    bald_nodes, bald_bridges, bald_sum = observe(target, "bald-program", case, candidate=True)
    if bald_nodes != ref_nodes:
        raise Finding(f"live-set mismatch: {mode} {sorted(ref_nodes)}, bald {sorted(bald_nodes)}")
    if bald_bridges != ref_bridges:
        raise Finding(
            f"bridge-section mismatch: {mode} {sorted(ref_bridges)}, bald {sorted(bald_bridges)}")
    if bald_sum != ref_sum:
        raise Finding(f"execution mismatch: {mode}={ref_sum}, bald={bald_sum}")


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    own, targets = split_arguments(sys.argv)
    budget, seed, bald = parse_args(own)
    return run_target_cases(
        "semantic GC reachability", "bald-gc-semantic-", budget, seed, bald, targets,
        fuzz_case, Finding, HarnessError, tools=("gcc", "ar", "nm", "readelf"),
    )


if __name__ == "__main__":
    sys.exit(main())
