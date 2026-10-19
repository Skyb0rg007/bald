#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build, recheck and fuzz the MSVC demangling corpus of bald-msvc-demangle.

The corpus (crates/bald-msvc-demangle/tests/data/lld-link-23.1.1.tsv.zst)
pairs each MSVC-mangled name with the name lld-link prints for it in a
/lldmap. To learn lld's names, an object defining every name (one `nop`
label each) is assembled with llvm-mc and linked twice with
`lld-link /opt:noref /lldmap`: once with /demangle:no, which pairs map
lines with mangled names, and once with the default /demangle.

    scripts/msvc-demangle-corpus.py generate -o corpus.tsv LIB.lib...
        Every `?` name the libraries define or reference (the committed
        corpus is MSVC 14.51's libcpmt.lib, libconcrt.lib and msvcprt.lib,
        from lld-link 23.1.1).
    scripts/msvc-demangle-corpus.py check [--bald target/debug/bald]
        Relinks the committed corpus's names with lld-link and requires the
        same names; with --bald, also links the object with Bald (as
        lld-link) and requires Bald's map to match lld's.
    scripts/msvc-demangle-corpus.py fuzz --bald target/debug/bald [-n N]
        Links N random mutations of corpus names with both linkers and
        requires the same maps: Bald must demangle or reject a malformed name
        exactly as lld-link does.

Options: --lld-link (default the pinned toolchain's, scripts/reference_lld.py), --llvm-mc and --llvm-nm (default
the LLVM 18 tools), --corpus (default the committed corpus).
"""

import argparse
import random
import subprocess
import sys
import tempfile
from pathlib import Path

from reference_lld import reference_lld

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "crates/bald-msvc-demangle/tests/data/lld-link-23.1.1.tsv.zst"
LLVM_BIN = Path("/usr/lib/llvm-18/bin")


def run(command, **kwargs):
    result = subprocess.run(command, capture_output=True, **kwargs)
    if result.returncode != 0:
        sys.exit(f"{command[0]} failed:\n{result.stderr.decode(errors='replace')}")
    return result.stdout


def map_names(path):
    """The symbol names of an /lldmap, in address order."""
    names = []
    for line in Path(path).read_bytes().split(b"\n"):
        # Symbol lines are a 24-character header and a 16-space indent.
        if len(line) > 40 and line[24:40] == b" " * 16:
            names.append(line[40:].decode("utf-8", errors="replace"))
    return names


def assemble(names, directory, llvm_mc):
    """An object defining `entry` and then every name, in order."""
    lines = [".text", ".globl entry", "entry:", "ret"]
    for name in names:
        lines += [f'.globl "{name}"', f'"{name}":', "nop"]
    source = Path(directory) / "defs.s"
    source.write_text("\n".join(lines) + "\n")
    obj = Path(directory) / "defs.obj"
    run([llvm_mc, "-triple", "x86_64-pc-windows-msvc", "-filetype=obj", str(source), "-o", str(obj)])
    return obj


def link_map(linker, obj, directory, tag, *flags):
    """The symbol names of `linker`'s /lldmap for `obj`, without `entry`."""
    out = Path(directory) / f"{tag}.map"
    run(
        linker
        + ["/entry:entry", "/subsystem:console", "/nodefaultlib", "/opt:noref"]
        + list(flags)
        + [f"/lldmap:{out}", f"/out:{Path(directory) / tag}.exe", str(obj)]
    )
    names = map_names(out)
    if not names or names[0] != "entry":
        sys.exit(f"{tag}: unexpected map {out}")
    return names[1:]


def lld_names(names, args, directory, bald=None):
    """lld-link's map names for `names`, and Bald's if `bald` is given."""
    obj = assemble(names, directory, args.llvm_mc)
    raw = link_map([args.lld_link], obj, directory, "raw", "/demangle:no")
    if raw != names:
        sys.exit("lld-link's /demangle:no map does not list the names in order")
    lld = link_map([args.lld_link], obj, directory, "lld")
    if bald is None:
        return lld, None
    link = Path(directory) / "lld-link"
    if not link.exists():
        link.symlink_to(Path(bald).resolve())
    return lld, link_map([str(link), "--no-fork"], obj, directory, "bald")


def read_corpus(path):
    data = run(["zstd", "-dc", str(path)]) if str(path).endswith(".zst") else Path(path).read_bytes()
    pairs = []
    for line in data.decode().splitlines():
        mangled, demangled = line.split("\t")
        pairs.append((mangled, demangled))
    return pairs


def compare(names, expected, got, what):
    bad = [(n, e, g) for n, e, g in zip(names, expected, got) if e != g]
    for name, want, have in bad[:20]:
        print(f"{name}\n  lld:  {want}\n  {what}: {have}")
    demangled = sum(1 for n, e in zip(names, expected) if n != e)
    print(f"{what}: {len(names) - len(bad)} of {len(names)} names match ({demangled} demangle)")
    return not bad


def generate(args):
    names = set()
    for lib in args.libs:
        for name in run([args.llvm_nm, "--format=just-symbols", lib]).decode().split("\n"):
            if name.startswith("?"):
                names.add(name)
    names = sorted(names)
    with tempfile.TemporaryDirectory() as directory:
        lld, _ = lld_names(names, args, directory)
    with open(args.output, "w") as out:
        for name, demangled in zip(names, lld):
            out.write(f"{name}\t{demangled}\n")
    print(f"{len(names)} names written to {args.output}")


def check(args):
    pairs = read_corpus(args.corpus)
    names = [name for name, _ in pairs]
    with tempfile.TemporaryDirectory() as directory:
        lld, bald = lld_names(names, args, directory, args.bald)
    ok = compare(names, [demangled for _, demangled in pairs], lld, "lld-link")
    if bald is not None:
        ok = compare(names, lld, bald, "bald") and ok
    return ok


def mutate(name, names, rng):
    alphabet = "?@$0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcxyz<>."
    name = list(name)
    for _ in range(rng.randint(1, 4)):
        at = rng.randint(0, len(name))
        kind = rng.randrange(5)
        if kind == 0 and at < len(name):
            del name[at]
        elif kind == 1:
            name.insert(at, rng.choice(alphabet))
        elif kind == 2 and at < len(name):
            name[at] = rng.choice(alphabet)
        elif kind == 3:
            del name[at:]
        else:
            other = rng.choice(names)
            start = rng.randrange(len(other))
            name[at:at] = other[start : start + rng.randint(0, 24)]
    return "".join(name)


def fuzz(args):
    names = [name for name, _ in read_corpus(args.corpus)]
    rng = random.Random(args.seed)
    mutated = set()
    while len(mutated) < args.count:
        name = mutate(rng.choice(names), names, rng)
        # Names the assembler or linker treat specially are left out.
        if name[:1] == "?" or (name[:1] == "." and len(name) > 1 and not name.startswith(".L")):
            mutated.add(name)
    mutated = sorted(mutated)
    with tempfile.TemporaryDirectory() as directory:
        lld, bald = lld_names(mutated, args, directory, args.bald)
    return compare(mutated, lld, bald, "bald")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lld-link", default=None,
                        help="lld-link to compare with (default: the reference, scripts/reference_lld.py)")
    parser.add_argument("--llvm-mc", default=str(LLVM_BIN / "llvm-mc"))
    parser.add_argument("--llvm-nm", default=str(LLVM_BIN / "llvm-nm"))
    parser.add_argument("--corpus", default=str(CORPUS))
    commands = parser.add_subparsers(dest="command", required=True)
    generate_parser = commands.add_parser("generate")
    generate_parser.add_argument("-o", "--output", required=True)
    generate_parser.add_argument("libs", nargs="+")
    check_parser = commands.add_parser("check")
    check_parser.add_argument("--bald")
    fuzz_parser = commands.add_parser("fuzz")
    fuzz_parser.add_argument("--bald", required=True)
    fuzz_parser.add_argument("-n", "--count", type=int, default=20000)
    fuzz_parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    args.lld_link = args.lld_link or reference_lld("lld-link")
    if args.command == "generate":
        generate(args)
    elif not {"check": check, "fuzz": fuzz}[args.command](args):
        sys.exit(1)


if __name__ == "__main__":
    main()
