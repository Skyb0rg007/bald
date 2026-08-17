#!/usr/bin/env python3
"""Semantically fuzz LTO symbol resolution: which definitions survive a link.

Every case mixes IR objects, ordinary objects and an archive of IR members,
then links them with GNU ld and Bald and runs the result. The plugin deletes
any prevailing definition the linker does not claim as a root, so the question
this fuzzer asks is the one three defects have hidden behind: does the linker's
claim match the set of symbols the link actually needs?

The interesting references are the ones that do not look like references at
the moment the plugin asks. An ordinary object's call reaches an IR definition
across the boundary. `--wrap` renames a reference after resolutions are
reported, so the wrapper and the `__real_` alias are needed under names
nothing mentions. `-u` names a root no object references. An archive member is
pulled in only if something still needs it once IR is in play.

An independent model computes archive extraction, the winning definition for
every symbol, the effect of each wrap, and therefore the program's exact exit
status. GNU ld must reproduce the model before its result is accepted as a
reference, and Bald must then match it.

Usage: python3 scripts/fuzz-lto-resolution.py [seconds] [seed] [--bald PATH]
"""

import hashlib
import json
import os
from pathlib import Path
import random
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


def run(cmd, *, cwd, candidate=False, timeout=90):
    try:
        return subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=dict(os.environ, BALD_CACHE="0") if candidate else None,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        error = Finding if candidate else HarnessError
        raise error(f"hang: {' '.join(str(part) for part in cmd)}") from exc


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, contents):
    Path(path).write_text(contents, encoding="utf-8")


def weight(index):
    return index % 7 + 1


EXIT_HELPER = """
static __inline__ void exit_now(int code) {
  __asm__ __volatile__("syscall" :: "a"(60), "D"(code) : "memory");
  __builtin_unreachable();
}
"""


def ir_unit(symbols, wraps, calls):
    """One C translation unit compiled to slim IR."""
    lines = []
    for symbol in symbols:
        lines.append(f'int {symbol["name"]}(void) {{ return {symbol["value"]}; }}')
    for wrap in wraps:
        target = wrap["target"]
        lines.append(f"int __real_{target}(void);")
        lines.append(
            f"int __wrap_{target}(void)"
            f' {{ return __real_{target}() + {wrap["bias"]}; }}'
        )
    for call in calls:
        lines.append(f'int {call["target"]}(void);')
        lines.append(
            f'int {call["name"]}(void) {{ return {call["target"]}(); }}'
        )
    return "\n".join(lines) + "\n"


def regular_unit(symbols, wraps, calls):
    """The same shapes as assembly, so the definitions are never IR."""
    lines = [".text"]
    for symbol in symbols:
        name = symbol["name"]
        lines += [
            f".globl {name}",
            f".type {name}, @function",
            f"{name}:",
            f'  mov ${symbol["value"]}, %eax',
            "  ret",
            f".size {name}, .-{name}",
        ]
    for wrap in wraps:
        target = wrap["target"]
        lines += [
            f".globl __wrap_{target}",
            f".type __wrap_{target}, @function",
            f"__wrap_{target}:",
            "  sub $8, %rsp",
            f"  call __real_{target}@PLT",
            "  add $8, %rsp",
            f'  add ${wrap["bias"]}, %eax',
            "  ret",
        ]
    for call in calls:
        lines += [
            f'.globl {call["name"]}',
            f'.type {call["name"]}, @function',
            f'{call["name"]}:',
            "  sub $8, %rsp",
            f'  call {call["target"]}@PLT',
            "  add $8, %rsp",
            "  ret",
        ]
    return "\n".join(lines) + "\n"


def entry_unit(entries, regular):
    """The program: call every live entry point and exit with the checksum."""
    if regular:
        lines = [".text", ".globl _start", ".type _start, @function", "_start:", "  xor %ebx, %ebx"]
        for index, name in entries:
            lines += [
                f"  call {name}@PLT",
                f"  imul ${weight(index)}, %eax",
                "  add %eax, %ebx",
            ]
        lines += [
            "  mov %ebx, %edi",
            "  and $255, %edi",
            "  mov $60, %eax",
            "  syscall",
        ]
        return "\n".join(lines) + "\n"
    lines = [f"int {name}(void);" for _, name in entries]
    lines.append(EXIT_HELPER)
    lines.append("void _start(void) {")
    lines.append("  int total = 0;")
    for index, name in entries:
        lines.append(f"  total += {weight(index)} * {name}();")
    lines.append("  exit_now(total & 255);")
    lines.append("}")
    return "\n".join(lines) + "\n"


def compile_ir(case, stem, source, pie=False):
    write(case / f"{stem}.c", source)
    result = run(
        [
            "gcc",
            "-O2",
            "-flto",
            "-fno-fat-lto-objects",
            "-ffreestanding",
            "-fpie" if pie else "-fno-pie",
            "-c",
            "-o",
            f"{stem}.o",
            f"{stem}.c",
        ],
        cwd=case,
    )
    require_success(result, f"compiling {stem}")


def assemble(case, stem, source):
    write(case / f"{stem}.s", source)
    result = run(["cc", "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
    require_success(result, f"assembling {stem}")


def linker_dir(case, linker, name):
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / "ld"
    if not link.exists():
        target = Path(linker)
        link.symlink_to(target if target.is_absolute() else shutil.which(linker))
    return directory


def link(linker, name, output, case, inputs, options, pie, *, candidate=False):
    directory = linker_dir(case, linker, name)
    flags = [
        f"-B{directory}",
        "-O2",
        "-flto",
        "-pie" if pie else "-no-pie",
        "-nostdlib",
        "-ffreestanding",
        "-Wl,-e,_start",
        "-Wl,--build-id=none",
    ]
    flags.extend(f"-Wl,{option}" for option in options)
    result = run(
        ["gcc", *flags, "-o", output, *inputs],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {output}", candidate=candidate)


def execute(program, case, expected, *, candidate=False):
    result = run([case / program], cwd=case, candidate=candidate, timeout=20)
    if result.returncode == expected:
        return
    error = Finding if candidate else HarnessError
    detail = (
        f"signal {-result.returncode}"
        if result.returncode < 0
        else f"exit {result.returncode}"
    )
    raise error(f"{program} returned {detail}, expected {expected}")


def generate(case, rng):
    count = rng.randint(4, 8)
    symbols = []
    for index in range(count):
        # Where the definition lives decides whether the plugin owns it: an
        # archive member additionally has to be pulled in before anything can.
        home = rng.choices(
            ("ir_a", "ir_b", "regular", "archive_ir", "archive_regular"),
            weights=(4, 3, 3, 3, 2),
        )[0]
        symbols.append(
            {
                "index": index,
                "name": f"sym_{index}",
                "home": home,
                "value": rng.randint(1, 40),
            }
        )

    # Every symbol is reached either straight from the entry point or through
    # a forwarder in another unit, so a reference can cross the IR boundary in
    # either direction.
    forwarders = []
    entries = []
    for symbol in symbols:
        via = rng.choices(("direct", "ir_a", "ir_b", "regular"), weights=(4, 2, 2, 2))[0]
        symbol["caller"] = via
        if via == "direct":
            entries.append((symbol["index"], symbol["name"]))
        else:
            name = f"call_{symbol['index']}"
            forwarders.append({"name": name, "target": symbol["name"], "home": via})
            entries.append((symbol["index"], name))

    wraps = []
    for symbol in symbols:
        if rng.random() < 0.25:
            wraps.append(
                {
                    "target": symbol["name"],
                    "bias": rng.randint(1, 20),
                    "home": rng.choice(("ir_a", "ir_b", "regular")),
                }
            )

    entry_regular = rng.random() < 0.5
    gc_sections = rng.random() < 0.5
    export_dynamic = rng.random() < 0.3
    wrapped_names = {wrap["target"] for wrap in wraps}
    # --defsym aliases a definition nothing else references by that name, and
    # the alias is resolved long after the plugin has had its say. Alias an
    # unwrapped symbol: an alias names the definition, so renaming a
    # *reference* has nothing to do with it, and keeping the two apart keeps
    # the oracle unambiguous.
    defsym = None
    candidates = [s for s in symbols if s["name"] not in wrapped_names]
    if candidates and rng.random() < 0.4:
        victim = rng.choice(candidates)
        defsym = {"alias": f"alias_{victim['index']}", "target": victim["name"],
                  "index": victim["index"], "value": victim["value"]}
        entries.append((victim["index"], defsym["alias"]))
    # --exclude-libs only shows itself when the link exports anything.
    exclude_libs = export_dynamic and rng.random() < 0.6
    # These links have no libc and no interpreter, so a dynamic symbol table
    # exists only in a PIE. Export cases are built as one; the rest stay
    # static, where the plugin's decisions are just as visible at runtime.
    pie = export_dynamic

    units = {
        home: {"symbols": [], "wraps": [], "calls": []}
        for home in ("ir_a", "ir_b", "regular", "archive_ir", "archive_regular")
    }
    for symbol in symbols:
        units[symbol["home"]]["symbols"].append(symbol)
    for wrap in wraps:
        units[wrap["home"]]["wraps"].append(wrap)
    for forwarder in forwarders:
        units[forwarder["home"]]["calls"].append(forwarder)

    for home in ("ir_a", "ir_b"):
        compile_ir(case, home, ir_unit(**units[home]), pie)
    assemble(case, "regular", regular_unit(**units["regular"]))
    compile_ir(case, "member_ir", ir_unit(**units["archive_ir"]), pie)
    assemble(case, "member_regular", regular_unit(**units["archive_regular"]))
    result = run(
        ["ar", "rcs", "libmembers.a", "member_ir.o", "member_regular.o"], cwd=case
    )
    require_success(result, "building the member archive")
    if entry_regular:
        assemble(case, "entry", entry_unit(entries, True))
    else:
        compile_ir(case, "entry", entry_unit(entries, False), pie)

    # Every symbol is called, so every archive member that defines one is
    # extracted; --gc-sections cannot collect a reachable definition.
    #
    # --wrap only renames a reference that is still undefined when the link
    # resolves it. A call from IR to IR is not: the plugin merges those units
    # and settles it internally, before wrapping can apply. Every other
    # combination crosses the boundary and is wrapped, which both GNU ld and
    # Bald agree on.
    ir_homes = ("ir_a", "ir_b", "archive_ir")
    total = 0
    for symbol in symbols:
        caller_unit = "entry" if symbol["caller"] == "direct" else symbol["caller"]
        caller_is_ir = (
            caller_unit in ("ir_a", "ir_b") if caller_unit != "entry" else not entry_regular
        )
        target_is_ir = symbol["home"] in ir_homes
        value = symbol["value"]
        # --wrap renames undefined references and nothing else. A call inside
        # the unit that defines its target was never undefined, and a call
        # from IR to IR stops being undefined when the plugin merges them.
        symbol["wrapped"] = (
            symbol["name"] in wrapped_names
            and caller_unit != symbol["home"]
            and not (caller_is_ir and target_is_ir)
        )
        if symbol["wrapped"]:
            value += next(w["bias"] for w in wraps if w["target"] == symbol["name"])
        total += weight(symbol["index"]) * value
    if defsym:
        # The alias names the definition, so it is the unwrapped value.
        total += weight(defsym["index"]) * defsym["value"]
    expected = total & 0xFF

    options = [f'--wrap={wrap["target"]}' for wrap in wraps]
    if gc_sections:
        options.append("--gc-sections")
    if export_dynamic:
        options.append("--export-dynamic")
    if defsym:
        options.append(f'--defsym={defsym["alias"]}={defsym["target"]}')
    if exclude_libs:
        options.append("--exclude-libs=libmembers.a")
    # -u names a root nothing references, which the claim has to honour too.
    undefined = []
    if wraps and rng.random() < 0.4:
        undefined = [f'__wrap_{wraps[0]["target"]}']
        options.append(f"--undefined={undefined[0]}")

    # With --export-dynamic every surviving definition is exported;
    # --exclude-libs takes the archive's back out, and after LTO the plugin's
    # objects no longer carry the archive name that decision is usually made
    # from.
    archive_homes = ("archive_ir", "archive_regular")
    exports = None
    if export_dynamic:
        exports = sorted(
            symbol["name"]
            for symbol in symbols
            if not (exclude_libs and symbol["home"] in archive_homes)
        )
    manifest = {
        "symbols": symbols,
        "defsym": defsym,
        "pie": pie,
        "exclude_libs": exclude_libs,
        "exports": exports,
        "forwarders": forwarders,
        "wraps": wraps,
        "entry_regular": entry_regular,
        "gc_sections": gc_sections,
        "export_dynamic": export_dynamic,
        "undefined": undefined,
        "options": options,
        "expected_exit": expected,
        "coverage": {
            "wrapped": any(symbol.get("wrapped") for symbol in symbols),
            "wrap_suppressed_by_ir": any(
                symbol["name"] in wrapped_names and not symbol["wrapped"]
                for symbol in symbols
            ),
            "archive_ir": any(s["home"] == "archive_ir" for s in symbols),
            "ir_from_regular": any(
                f["home"] == "regular"
                and next(s for s in symbols if s["name"] == f["target"])["home"]
                in ("ir_a", "ir_b", "archive_ir")
                for f in forwarders
            ),
            "gc_sections": gc_sections,
            "undefined_root": bool(undefined),
            "relocatable_stage": False,
            "defsym_alias": bool(defsym),
            "excluded_archive": exclude_libs,
        },
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return options, expected, exports, pie


def dynamic_exports(path, case, *, candidate=False):
    result = run(["readelf", "--dyn-syms", "-W", path], cwd=case, candidate=candidate)
    require_success(result, f"reading {Path(path).name}", candidate=candidate)
    names = set()
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[6] != "UND" and fields[7].startswith("sym_"):
            names.add(fields[7].split("@")[0])
    return sorted(names)


def link_partial(linker, name, output, case, inputs, pie, *, candidate=False):
    """Combine inputs into one relocatable object, through the driver.

    A driver-run `-flto -r` line carries the plugin's pass-through libraries,
    and those have nothing to contribute to an object: their archives are not
    extracted, and -lgcc_s is a shared library, which a relocatable link
    rejects. Materializing them turned every such link into an error.
    """
    directory = linker_dir(case, linker, name)
    # Deliberately not -nostdlib: a plain driver line is what carries the
    # plugin's -pass-through options, and those are what the relocatable path
    # has to survive. Suppressing them hides the very thing under test.
    flags = [f"-B{directory}", "-O2", "-flto", "-r"]
    if pie:
        flags.append("-fpie")
    result = run(
        ["gcc", *flags, "-o", output, *inputs], cwd=case, candidate=candidate
    )
    require_success(result, f"building {output}", candidate=candidate)


def fuzz_case(case, bald, rng):
    options, expected, exports, pie = generate(case, rng)
    inputs = ["entry.o", "ir_a.o", "ir_b.o", "regular.o", "libmembers.a"]
    # Some cases fold the IR objects into one relocatable object first, so the
    # final link consumes a partial the plugin produced rather than the IR.
    if rng.random() < 0.3:
        link_partial("ld", "gnu", "gnu-partial.o", case, ["ir_a.o", "ir_b.o"], pie)
        link_partial(
            str(bald),
            "bald",
            "bald-partial.o",
            case,
            ["ir_a.o", "ir_b.o"],
            pie,
            candidate=True,
        )
        gnu_inputs = ["entry.o", "gnu-partial.o", "regular.o", "libmembers.a"]
        bald_inputs = ["entry.o", "bald-partial.o", "regular.o", "libmembers.a"]
        manifest = json.loads((case / "manifest.json").read_text(encoding="utf-8"))
        manifest["coverage"]["relocatable_stage"] = True
        write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    else:
        gnu_inputs = bald_inputs = inputs
    link("ld", "gnu", "gnu.out", case, gnu_inputs, options, pie)
    execute("gnu.out", case, expected)
    if exports is not None:
        found = dynamic_exports(case / "gnu.out", case)
        if found != exports:
            raise HarnessError(f"GNU exports {found}, model {exports}")
    link(str(bald), "bald", "bald.out", case, bald_inputs, options, pie, candidate=True)
    execute("bald.out", case, expected, candidate=True)
    if exports is not None:
        found = dynamic_exports(case / "bald.out", case, candidate=True)
        if found != exports:
            raise Finding(f"exports {found}, model {exports}")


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
    missing = [tool for tool in ("gcc", "cc", "ar", "ld") if not shutil.which(tool)]
    if missing:
        print("skipping LTO resolution fuzzing: missing " + ", ".join(missing))
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping LTO resolution fuzzing: x86-64 execution oracle required")
        return 0
    probe = subprocess.run(
        ["gcc", "-print-file-name=liblto_plugin.so"], capture_output=True
    )
    if probe.returncode != 0 or not os.path.exists(
        probe.stdout.decode().strip()
    ):
        print("skipping LTO resolution fuzzing: no GCC LTO plugin")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-lto-resolution-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    covered = {}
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
                print(
                    f"harness error at case {cases}, seed {case_seed}: {exc}",
                    file=sys.stderr,
                )
                print(f"preserved at {target}", file=sys.stderr)
                return 2
            except Finding as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"finding-{case_seed}-{digest}"
                os.replace(case, target)
                print(f"[{cases}] finding, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 1
            manifest = json.loads((case / "manifest.json").read_text(encoding="utf-8"))
            for state, reached in manifest["coverage"].items():
                covered[state] = covered.get(state, 0) + int(reached)
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    states = ", ".join(f"{state} {count}" for state, count in sorted(covered.items()))
    print(f"{cases} LTO resolution cases — clean [{states}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
