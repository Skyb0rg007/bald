#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz ELF symbol resolution with layout-independent probes.

Random objects (locals, globals with every visibility, weak definitions and
references, COMDAT groups, commons, merged strings, alignments up to 4096)
carry probe tables of relocated words and, on x86-64, code probes (`lea
sym(%rip)`, `mov sym@GOTPCREL(%rip)`, `movabs $sym`). Each case is linked by
the reference and by bald in the same personality, every probe is decoded
(a relaxed GOT load included) and mapped back to `symbol+offset`, and the two
must agree. See scripts/fuzz_probes.py for the method.

References: GNU ld (`ld`, or the target's cross `*-linux-gnu-ld` where one is
installed) for the GNU personality, the pinned LLD for ld.lld. Modes cover
archives, groups, `-r` then link, `--gc-sections`, `--icf=all`,
`--sort-section`, `-z separate-code`, `--no-relax` and (x86-64) `-pie`.

Usage: uv run --script scripts/fuzz-symbolized-elf.py [--arch x86_64] [--seed N] [--seeds N] [--bald PATH]

Exits 1 when any case disagrees; those cases stay in --work with their
objects and both outputs.
"""

import argparse
import json
from pathlib import Path
import random
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fuzz_probes import (  # noqa: E402
    ELF_TARGETS, require_tools, resolve_seed, common_arguments, compare, default_bald, driver_dir, elf_objects, elf_probes, failure,
    new_case, reference_lld, seeds, shell,
)

MODES = [
    ("gnu", ""), ("lld", ""), ("gnu", "--gc-sections KEEP"), ("lld", "--gc-sections KEEP"),
    ("gnu", "RTHEN"), ("lld", "RTHEN"), ("gnu", "--gc-sections KEEP RTHEN"),
    ("gnu", "ARCH KEEP"), ("lld", "ARCH KEEP"), ("gnu", "ARCH"), ("lld", "ARCH"), ("gnu", "--start-group ARCH --end-group"),
    ("lld", "--icf=all --gc-sections KEEP"), ("gnu", "--sort-section=name"), ("lld", "--sort-section=name"),
    ("gnu", "--sort-section=alignment"), ("gnu", "-z separate-code --no-relax"), ("lld", "-z separate-code"),
    ("gnu", "-no-pie -z noseparate-code"),
    ("gnu", "-pie"), ("gnu", "-pie --gc-sections KEEP"),
    ("lld", "-pie -z notext --apply-dynamic-relocs"), ("lld", "-pie -z notext --apply-dynamic-relocs --gc-sections KEEP"),
]


def link(case, linker, extra, objects, who):
    if "ARCH" in extra:
        first, rest = objects[0], objects[1:]
        if rest:
            shell(f"rm -f lib.{who}.a; ar rcs lib.{who}.a {' '.join(rest)}", case)
            members = f"{first} lib.{who}.a"
        else:
            members = first
        return shell(f"BALD_CACHE=0 {linker} -e 0 {extra.replace('ARCH', '')} {members} -o out.{who}", case)
    if "RTHEN" in extra:
        return shell(f"BALD_CACHE=0 {linker} -r {' '.join(objects)} -o r.{who}.o && "
                     f"BALD_CACHE=0 {linker} -e 0 {extra.replace('RTHEN', '')} r.{who}.o -o out.{who}", case)
    return shell(f"BALD_CACHE=0 {linker} -e 0 {extra} {' '.join(objects)} -o out.{who}", case)


def run_case(seed, args, target, bald, references):
    rng = random.Random(seed)
    nobj = rng.randint(1, 5)
    sources, code = elf_objects(rng, nobj, target)
    case = new_case(args.work, f"{args.arch}-{seed}")
    driver_dir(case, bald, ["ld.bfd", "ld.lld"])
    for name, text in sources.items():
        (case / f"{name}.s").write_text(text)
        result = shell(f"llvm-mc -filetype=obj -triple={target.triple} {target.mc_flags} {name}.s -o {name}.o", case)
        if result.returncode:
            raise SystemExit(f"llvm-mc failed on seed {seed}: {result.stderr[:300]}")
    objects = [f"{name}.o" for name in sources]
    keep = " ".join(f"-u probe{o}" + (f" -u cprobe{o}" if target.code else "") for o in range(nobj))
    keys = list(range(nobj)) + [f"c{o}" for o in range(nobj)]
    found = []
    for personality, extra in MODES:
        if references[personality] is None or ("pie" in extra and not target.code):
            continue
        extra = extra.replace("KEEP", keep)
        outputs = {}
        for who, linker in (("ref", references[personality]), ("bald", "./" + ("ld.bfd" if personality == "gnu" else "ld.lld"))):
            result = link(case, linker, extra, objects, who)
            outputs[who] = failure(result) if result.returncode else elf_probes(case / f"out.{who}", nobj, target, code)
        reference = outputs["ref"]
        # GNU ld 2.42 refuses some PIE text words against protected symbols
        # defined in the output; GNU keeps an unresolved weak symbolic in a
        # PIE (0 in place) where bald resolves it at link time.
        if isinstance(reference, str) and "non-copyable protected" in reference:
            continue
        gnu_pie = personality == "gnu" and "-pie" in extra
        differences = compare(reference, outputs["bald"], keys, lambda _k, ref, _b: gnu_pie and ref == "0")
        found += [(personality, extra, *difference) for difference in differences]
    if not found:
        shutil.rmtree(case)
    return found


def main():
    parser = common_arguments(argparse.ArgumentParser(description=__doc__.split("\n")[0]))
    parser.add_argument("--arch", choices=sorted(ELF_TARGETS), default="x86_64")
    args = resolve_seed(parser.parse_args())
    require_tools("llvm-mc", "llvm-readelf", "ar")
    target = ELF_TARGETS[args.arch]
    bald = (args.bald or default_bald()).resolve()
    gnu = shutil.which(target.gnu_ld) if target.gnu_ld else None
    references = {"gnu": gnu, "lld": str(reference_lld("ld.lld"))}
    print(f"bald {bald}; GNU reference {gnu or '(none for this target)'}; LLD {references['lld']}; "
          f"first seed {args.seed}", flush=True)
    failed = ran = 0
    for seed in seeds(args):
        ran += 1
        found = run_case(seed, args, target, bald, references)
        if found:
            failed += 1
            print(seed, json.dumps(found)[:1500], flush=True)
    print(f"{failed} of {ran} cases disagree")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
