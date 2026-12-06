#!/usr/bin/env python3
"""Read debug info from a Bald-linked image with the pinned RAD converter."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "debug-reader"


def match(pattern, text, description):
    result = re.search(pattern, text, re.MULTILINE)
    if not result:
        raise ValueError(f"RAD dump is missing {description}")
    return result


def check_dump(text):
    # Use the source-file index, procedure's root scope, and actual address ranges.
    # A name in the string table or a line from another translation unit is insufficient.
    source = match(r"path: '[^'\n]*[/\\]second\.cpp'\s*\} // source_file\[(\d+)\]",
                   text, "the source record for second.cpp")[1]
    proc = match(r"^  'helper': // procedures\[(\d+)\]\n  \{\n((?:    [^\n]*\n)+)",
                 text, "the helper procedure")
    scope = match(r"^    root_scope_idx: (\d+)$", proc[2], "helper's root scope")[1]
    bounds = match(rf"^  // scope\[{scope}\]\n  \{{\n    proc_idx: {proc[1]} // helper\n"
                   r"(?:    [^\n]*\n)*?    voff_ranges: \[(0x[0-9a-f]+), (0x[0-9a-f]+)\)",
                   text, "helper's code address range")
    start, end = (int(value, 16) for value in bounds.groups())
    lines = re.findall(rf"\{{ \[(0x[0-9a-f]+), (0x[0-9a-f]+)\) file: {source}, line: 6 \}}", text)
    if not any(start <= int(lo, 16) < int(hi, 16) <= end for lo, hi in lines):
        raise ValueError("second.cpp:6 has no code range inside helper")

    shared = match(r"^  'Shared':\n  \{\n[^}]*?    members:\n    \{\n((?:      [^\n]*\n)+)",
                   text, "the Shared type definition")[1]
    for field, offset in (("value", 0), ("next", 8)):
        match(rf"^      '{field}': \{{ kind: DataField, type: [1-9]\d*, off: {offset} \}}$",
              shared, f"Shared.{field} at byte offset {offset}")


def run_case(work, kind, bald, radbin, clang):
    work.mkdir(parents=True, exist_ok=True)
    for source in ("shared.h", "first.cpp", "second.cpp"):
        shutil.copyfile(FIXTURE / source, work / source)
    pdb = kind == "pdb"
    inputs = ["first.o", "second.o"]
    debug = ["--target=x86_64-pc-windows-msvc", "-gcodeview"] if pdb else [
        "--target=x86_64-unknown-linux-gnu", "-gdwarf-4", "-fdeclspec"]
    commands = [[clang, *debug, "-g", "-O0", "-fno-exceptions", "-fno-rtti", "-fno-stack-protector",
                 "-c", Path(obj).with_suffix(".cpp"), "-o", obj] for obj in inputs]
    image = "reader.exe" if pdb else "reader.elf"
    debug_input = "reader.pdb" if pdb else image
    link = (["/entry:entry", "/subsystem:console", "/nodefaultlib", "/incremental:no", "/debug:full",
             "/out:" + image, "/pdb:" + debug_input] if pdb else ["-e", "entry", "-o", image])
    commands.extend([[bald, *link, *inputs], [radbin, "--rdi", "--deterministic", debug_input, "--out:reader.rdi"],
                     [radbin, "--dump", "--deterministic", "reader.rdi", "--out:reader.dump"]])
    for name in {image, debug_input, "reader.rdi", "reader.dump", *inputs}:
        (work / name).unlink(missing_ok=True)
    for command in commands:
        subprocess.run(command, cwd=work, check=True, timeout=90, env=dict(os.environ, BALD_CACHE="0"))
    check_dump((work / "reader.dump").read_text(encoding="utf-8"))
    print(f"{kind.upper()} passed: RAD resolved helper, Shared.value, Shared.next and second.cpp:6", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--bald", required=True, type=Path)
    parser.add_argument("--radbin", required=True, type=Path)
    parser.add_argument("--format", choices=["pdb", "elf"], required=True, action="append")
    args = parser.parse_args()
    compiler = shutil.which("clang++")
    if not compiler:
        parser.error("clang++ is required")
    for kind in args.format:
        run_case(args.work / kind, kind, args.bald.resolve(), args.radbin.resolve(), compiler)
