#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Synthetic links that isolate one front-end or write cost at a time.

Each shape is C source generated to look like a large Rust link where it
matters to a linker: long v0-mangled names, one section per function,
archives of many members of which only some are needed, version scripts
listing thousands of exports. A shape amplifies one cost (archive member
scanning, version-script classification, resolution, section headers,
write) so that a change worth 1 ms on a real link shows clearly.

  bench-synth.py gen [--shapes a,b] [--scale N] [--root DIR]
  bench-synth.py run [--shapes a,b] [--pairs N] [--bald BIN] [--wild BIN]
                     [--b-bald BIN] [--root DIR] [--phases]

`gen` compiles each shape into ROOT/SHAPE (default /root/scratch/synth;
keep it out of Git). `run` links each shape with paired, order-alternated
fresh-output runs and prints medians and the paired difference; with
--b-bald it compares two Bald builds instead of Bald and Wild. --phases
adds Bald's --stats and Wild's --time phase medians.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_env  # noqa: E402
import bench_exec  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = Path("/root/scratch/synth")
WILD = Path("/home/user/reference/wild/target/release/wild")
ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def mangled(rng: random.Random, crate: int, path: str, index: int, length: int) -> str:
    """A Rust v0-style symbol name of roughly `length` bytes."""
    disambiguator = "".join(rng.choice(ALPHA) for _ in range(11))
    segments = []
    while sum(len(s) for s in segments) < length - 40:
        word = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz_") for _ in range(rng.randint(4, 14)))
        segments.append(f"{len(word)}{word}")
    name = f"{path}{index}"
    return f"_RNvNtCs{disambiguator}_{len('crate') + len(str(crate))}crate{crate}{''.join(segments)}{len(name)}{name}"


class Shape:
    """Knobs of one synthetic link; `scale` multiplies the object counts."""

    def __init__(self, name: str, *, archives: int, members: int, objects: int = 0,
                 globals_: int, locals_: int, calls: int, name_len: int, live: float,
                 shared: bool = False, exported: float = 0.0, debug: bool = False,
                 data: int = 0, hot: int = 0, strip: bool = False, purpose: str = ""):
        self.name, self.archives, self.members, self.objects = name, archives, members, objects
        self.globals, self.locals, self.calls, self.name_len = globals_, locals_, calls, name_len
        self.live, self.shared, self.exported, self.debug = live, shared, exported, debug
        self.data, self.hot, self.strip, self.purpose = data, hot, strip, purpose


SHAPES = {
    shape.name: shape
    for shape in (
        # Expand/extract: thousands of archive members, half of them never
        # needed, each with long global and local names.
        Shape("archive-scan", archives=200, members=10, globals_=40, locals_=80, calls=6,
              name_len=120, live=0.5, purpose="member scan, lazy table, member parse"),
        # A dylib exporting a tenth of its globals by exact name, `local: *`
        # for the rest: every global is classified against the script.
        Shape("version-classify", archives=0, members=0, objects=400, globals_=300, locals_=10,
              calls=3, name_len=110, live=1.0, shared=True, exported=0.1,
              purpose="version-script parse and classification"),
        # Every object references the same few thousand hot names.
        Shape("resolve-heavy", archives=0, members=0, objects=600, globals_=60, locals_=10,
              calls=4, name_len=100, live=1.0, hot=3000,
              purpose="symbol resolution of widely shared references"),
        # Many small sections with long names, mostly data.
        Shape("sections", archives=100, members=10, globals_=20, locals_=20, calls=2,
              name_len=110, live=0.6, data=200, purpose="section headers and names"),
        # Front end alone: little to lay out or write (tiny bodies, no symbol
        # table), so the write phase, where Bald leads, cannot hide it.
        # Archive scanning and extraction: a twentieth of the members load.
        Shape("front-scan", archives=400, members=10, globals_=60, locals_=60, calls=2,
              name_len=120, live=0.05, strip=True, purpose="front end: member scan and extraction"),
        # Loading and resolving: nearly every member loads, as in Zed.
        Shape("front-load", archives=300, members=10, globals_=60, locals_=40, calls=2,
              name_len=120, live=0.95, strip=True, purpose="front end: member load, parse and resolution"),
        # Debug info: a write-heavy output.
        Shape("debug", archives=100, members=10, globals_=40, locals_=20, calls=6,
              name_len=110, live=0.7, debug=True, purpose="debug sections, relocations, write"),
    )
}


def member_source(shape: Shape, rng: random.Random, unit: int, names: list[list[str]],
                  live_units: list[int], hot: list[str]) -> str:
    """One translation unit: `globals` functions calling into other units."""
    out = ["typedef long L;"]
    own = names[unit]
    pool = live_units if unit in set(live_units) else range(len(names))
    pool = list(pool)
    callees: list[str] = []
    for index in range(len(own)):
        picked = []
        for _ in range(shape.calls):
            target = rng.choice(pool)
            picked.append(rng.choice(names[target]))
        if hot:
            picked.extend(rng.sample(hot, min(len(hot), 8)))
        callees.append(picked)
    declared = sorted({callee for picked in callees for callee in picked} | set(own))
    out += [f"L {name}(L);" for name in declared]
    locals_ = [mangled(rng, unit, "local", index, shape.name_len) for index in range(shape.locals)]
    for index, name in enumerate(locals_):
        out.append(f"static __attribute__((noinline,used)) L {name}(L x) {{ return x * {index + 3} ^ {unit}; }}")
    for index in range(shape.data):
        data = mangled(rng, unit, "DATA", index, shape.name_len)
        out.append(f"__attribute__((used)) const L {data}[4] = {{{index}, {unit}, {index ^ unit}, 7}};")
    for index, name in enumerate(own):
        body = " + ".join(f"{callee}(x + {k})" for k, callee in enumerate(callees[index]))
        local = locals_[index % len(locals_)] if locals_ else None
        extra = f" + {local}(x)" if local else ""
        out.append(f"__attribute__((noinline)) L {name}(L x) {{ if (x != 12345) return x; return {body or '0'}{extra}; }}")
    return "\n".join(out) + "\n"


def compile_unit(args: tuple[Path, str, list[str]]) -> None:
    source, text, flags = args
    if source.with_suffix(".o").exists() and source.exists() and source.read_text() == text:
        return
    source.write_text(text)
    subprocess.run(["clang", "-c", "-O1", "-fPIC", "-ffunction-sections", "-fdata-sections",
                    "-fno-asynchronous-unwind-tables", *flags, str(source), "-o", str(source.with_suffix(".o"))],
                   check=True)


def generate(shape: Shape, scale: int, root: Path) -> Path:
    rng = random.Random(int(hashlib.sha256(shape.name.encode()).hexdigest()[:8], 16))
    directory = root / shape.name
    (directory / "src").mkdir(parents=True, exist_ok=True)
    in_archives = shape.archives * shape.members * scale
    units = in_archives + shape.objects * scale
    names = [[mangled(rng, unit, "f", index, shape.name_len) for index in range(shape.globals)]
             for unit in range(units)]
    hot = [name for unit in rng.sample(range(units), min(units, max(1, shape.hot // max(1, shape.globals))))
           for name in names[unit]][: shape.hot]
    live_units = sorted(rng.sample(range(units), max(1, int(units * shape.live))))
    flags = ["-g"] if shape.debug else []
    jobs = []
    for unit in range(units):
        jobs.append((directory / "src" / f"u{unit:05}.c",
                     member_source(shape, rng, unit, names, live_units, hot), flags))
    roots = [names[unit][0] for unit in live_units]
    entry = ["typedef long L;"] + [f"L {name}(L);" for name in roots]
    entry.append("void _start(void) { L s = 0;")
    entry += [f"  s += {name}(s & 1);" for name in roots]
    entry.append('  __asm__ volatile("mov $60, %%eax\\n xor %%edi, %%edi\\n syscall" :: "r"(s) : "rax", "rdi");')
    entry.append("}")
    jobs.append((directory / "src" / "entry.c", "\n".join(entry) + "\n", flags))
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        list(pool.map(compile_unit, jobs))
    inputs = [str(directory / "src" / "entry.o")]
    per_archive = shape.members * scale
    for archive in range(shape.archives):
        path = directory / f"lib{archive:04}.a"
        members = [str(directory / "src" / f"u{unit:05}.o")
                   for unit in range(archive * per_archive, (archive + 1) * per_archive)]
        path.unlink(missing_ok=True)
        subprocess.run(["llvm-ar", "rcs", str(path), *members], check=True)
        inputs.append(str(path))
    inputs += [str(directory / "src" / f"u{unit:05}.o") for unit in range(in_archives, units)]
    # As rustc passes it; Wild collects sections by default, so say it to both.
    args = ["-m", "elf_x86_64", "--hash-style=gnu", "--build-id", "-z", "relro", "-z", "now", "--gc-sections"]
    if shape.strip:
        args.append("--strip-all")
    if shape.shared:
        exported = [name for unit in names for name in unit if rng.random() < shape.exported]
        script = directory / "exports.map"
        script.write_text("{\n  global:\n" + "".join(f"    {name};\n" for name in exported) + "\n  local:\n    *;\n};\n")
        args += ["-shared", f"--version-script={script}", "-soname", f"lib{shape.name}.so"]
    else:
        args += ["-static", "-e", "_start"]
    # Groups keep archives order-independent, as rustc's do not need to be.
    args += ["--start-group", *inputs[1:], "--end-group"] if shape.archives else inputs[1:]
    args.insert(0, inputs[0])
    (directory / "link.json").write_text(json.dumps({"args": args, "shared": shape.shared}, indent=1))
    size = sum(os.path.getsize(path) for path in inputs if os.path.exists(path))
    print(f"{shape.name}: {units} units, {size >> 20} MiB of inputs ({shape.purpose})")
    return directory


def link_command(binary: str, kind: str, args: list[str], out: Path, phases: bool) -> list[str]:
    command = [binary]
    if kind == "bald":
        command += ["--no-incremental"] + (["--stats"] if phases else [])
    elif phases:
        command += ["--time"]
    return command + args + ["-o", str(out)]


def phase_times(kind: str, stderr: str) -> dict[str, float]:
    import re
    times: dict[str, float] = {}
    if kind == "bald":
        for match in re.finditer(r"bald:\s+([\w-]+):\s+([\d.]+) ms", stderr):
            times[match[1]] = float(match[2])
    else:
        # Wild's --time prints a tree; top-level phases start in column 0.
        for match in re.finditer(r"^[\u251c\u250c\u2514]\S*\s+(\d+\.\d+)\s+(.*)$", stderr, re.M):
            times[match[2].strip()] = float(match[1])
    return times


def phase_groups(kind: str, times: dict[str, float]) -> dict[str, float]:
    """Front end (inputs to resolved sections), layout and write, as close as
    the two linkers' phases allow: Wild's garbage collection runs inside its
    layout, Bald's in its front end."""
    groups = {"front": 0.0, "layout": 0.0, "write": 0.0}
    group = "front"
    for stage, ms in times.items():
        if kind == "bald":
            group = "layout" if stage == "layout" else "write" if stage in ("write", "compress-debug") else "front"
        elif stage == "Layout":
            group = "layout"
        elif stage.startswith("Write output"):
            group = "write"
        elif group == "layout":
            group = "write"
        groups[group] += ms
    return groups


def compare(shape: str, root: Path, pairs: int, sides: list[tuple[str, str, str]], phases: bool) -> None:
    link = json.loads((root / shape / "link.json").read_text())
    out_dir = ROOT / "target" / "synth-out"
    out_dir.mkdir(parents=True, exist_ok=True)
    environment = bench_env.cold_link_environment()
    samples: dict[str, list[float]] = {label: [] for label, _, _ in sides}
    stages: dict[str, dict[str, list[float]]] = {label: {} for label, _, _ in sides}

    def once(label: str, binary: str, kind: str, record: bool) -> None:
        out = out_dir / f"{shape}-{label}.out"
        bench_exec.remove_output(out)
        ms, code, drained, err = bench_exec.run(link_command(binary, kind, link["args"], out, False),
                                                cwd=root / shape, environment=environment, timeout=600)
        if code != 0 or not drained:
            raise SystemExit(f"{label} failed on {shape} ({code}): {err[-800:]}")
        if not link["shared"] and record and subprocess.run([str(out)]).returncode != 0:
            raise SystemExit(f"{label}'s {shape} output did not exit 0")
        if record:
            samples[label].append(ms)
        if phases and record:
            bench_exec.remove_output(out)
            run = subprocess.run(link_command(binary, kind, link["args"], out, True), cwd=root / shape,
                                 env=environment, capture_output=True, text=True)
            times = phase_times(kind, run.stdout + run.stderr)
            for stage, value in (times | phase_groups(kind, times)).items():
                stages[label].setdefault(stage, []).append(value)
        bench_exec.remove_output(out)

    for label, binary, kind in sides:
        once(label, binary, kind, False)
    for pair in range(pairs):
        order = sides if pair % 2 == 0 else list(reversed(sides))
        for label, binary, kind in order:
            once(label, binary, kind, True)
    (a, _, _), (b, _, _) = sides
    deltas = [y - x for x, y in zip(samples[a], samples[b])]
    rng = random.Random(1)
    boots = sorted(statistics.mean(rng.choices(deltas, k=len(deltas))) for _ in range(2000))
    median_a, median_b = statistics.median(samples[a]), statistics.median(samples[b])
    print(f"{shape}: {a} {median_a:.1f} ms, {b} {median_b:.1f} ms, {b}/{a} {median_b / median_a:.3f}; "
          f"{b}-{a} {statistics.mean(deltas):+.1f} ms (95% CI {boots[50]:+.1f}..{boots[1949]:+.1f})")
    if phases:
        for label, _, _ in sides:
            grouped = "  ".join(f"{group} {statistics.median(stages[label][group]):.1f}"
                                for group in ("front", "layout", "write"))
            text = "  ".join(f"{stage} {statistics.median(values):.1f}" for stage, values in stages[label].items()
                             if stage not in ("front", "layout", "write") and statistics.median(values) >= 0.3)
            print(f"  {label}: [{grouped}]  {text}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("gen", "run"))
    parser.add_argument("--shapes", default=",".join(SHAPES))
    parser.add_argument("--scale", type=int, default=1)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--pairs", type=int, default=15)
    parser.add_argument("--bald", default=str(ROOT / "target" / "release" / "bald"))
    parser.add_argument("--b-bald", help="compare against this Bald build instead of Wild")
    parser.add_argument("--wild", default=str(WILD))
    parser.add_argument("--phases", action="store_true")
    options = parser.parse_args()
    shapes = [name for name in options.shapes.split(",") if name]
    for name in shapes:
        if name not in SHAPES:
            raise SystemExit(f"unknown shape {name}; shapes: {', '.join(SHAPES)}")
    if options.command == "gen":
        for name in shapes:
            generate(SHAPES[name], options.scale, options.root)
        return
    if options.b_bald:
        sides = [("A", options.bald, "bald"), ("B", options.b_bald, "bald")]
    else:
        sides = [("bald", options.bald, "bald"), ("wild", options.wild, "wild")]
    for name in shapes:
        compare(name, options.root, options.pairs, sides, options.phases)


if __name__ == "__main__":
    main()
