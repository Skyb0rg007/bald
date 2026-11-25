#!/usr/bin/env python3
"""Full-link checks for CTF budgets and archive/ELF data-model consistency."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", required=True, type=Path)
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    for tool in ("gcc", "objcopy"):
        if not shutil.which(tool):
            print(f"SKIP: {tool} unavailable")
            return 77
    spec = importlib.util.spec_from_file_location("ctf", Path(__file__).with_name("test-native-ctf.py"))
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    work = args.work or Path(tempfile.mkdtemp(prefix="native-ctf-limits-"))
    work.mkdir(parents=True, exist_ok=True)
    driver = work / "ld"
    driver.unlink(missing_ok=True)
    driver.symlink_to(args.bald.resolve())
    source, obj, plain = work / "input.c", work / "input.o", work / "plain.o"
    source.write_text("struct node { struct node *next; long value; }; struct node root;\n")
    base.run(["gcc", "-gctf", "-c", source, "-o", obj])
    base.run(["gcc", "-c", source, "-o", plain])
    env = {k: v for k, v in os.environ.items() if not k.startswith("BALD_INTERNAL_CTF_MAX_")}
    # GNU links merge CTF; ELF links default to LLD's behaviour, which keeps it as is.
    env.update(BALD_CACHE="0", BALD_PERSONALITY="gnu", LD_PRELOAD=str(base.denial_shim(work, "gcc")))
    results = []

    def case(name, input_file=obj, overrides=None, error=None):
        output = work / f"{name}.o"
        output.unlink(missing_ok=True)
        result = base.run([driver, "--no-fork", "-r", input_file, "-o", output],
                          env={**env, **(overrides or {})}, check=False)
        if error is None:
            assert result.returncode == 0 and output.is_file(), result.stderr
        else:
            assert result.returncode != 0 and error in result.stderr, (name, result.stderr)
        results.append({"name": name, "returncode": result.returncode, "stderr": result.stderr})

    case("default")
    case("low-types", overrides={"BALD_INTERNAL_CTF_MAX_TYPES": "1"}, error="limit")
    case("low-strings", overrides={"BALD_INTERNAL_CTF_MAX_STRINGS": "1"}, error="limit")
    case("low-references", overrides={"BALD_INTERNAL_CTF_MAX_REFERENCES": "1"}, error="ELF symbols for CTF")
    case("raised-types", overrides={"BALD_INTERNAL_CTF_MAX_TYPES": "2000000"})
    case("other-limit-remains", overrides={"BALD_INTERNAL_CTF_MAX_TYPES": "2000000", "BALD_INTERNAL_CTF_MAX_BYTES": "1"}, error="limit")
    for suffix in ("BYTES", "STRINGS", "TYPES", "REFERENCES", "DICTIONARIES"):
        variable = f"BALD_INTERNAL_CTF_MAX_{suffix}"
        for index, value in enumerate(("", "0", "-1", "+1", "01", "999999999999999999999999")):
            case(f"invalid-{suffix}-{index}", overrides={variable: value}, error=variable)
    case("type-id-overflow", overrides={"BALD_INTERNAL_CTF_MAX_TYPES": "2147483648"}, error="BALD_INTERNAL_CTF_MAX_TYPES")
    # Every link checks every limit, whether or not it merges CTF.
    case("ordinary-link-refuses-bad-ctf-config", input_file=plain, overrides={"BALD_INTERNAL_CTF_MAX_TYPES": "invalid"},
         error="BALD_INTERNAL_CTF_MAX_TYPES")
    empty_peer = work / "empty-peer.o"
    base.run(["objcopy", "--rename-section", ".note.GNU-stack=.ctf", obj, empty_peer])
    case("empty-ctf-peer", input_file=empty_peer)

    raw = work / "raw.ctf"
    base.run(["objcopy", "--dump-section", f".ctf={raw}", obj])
    dictionary = raw.read_bytes()
    elf_model = 1 if obj.read_bytes()[4] == 1 else 2
    for wrong in (False, True):
        # GNU archive metadata is LE; member length includes its own u64.
        member = struct.pack("<Q", len(dictionary) + 8) + dictionary
        member += bytes((-len(member)) % 8)
        model = (3 - elf_model) if wrong else elf_model
        archive = struct.pack("<5Q", 0x8B47F2A4D7623EEB, model, 1, 56 + len(member), 56)
        archive += struct.pack("<2Q", 0, 0) + member + b".ctf\0"
        path, wrapped = work / f"archive-{model}.ctf", work / f"archive-{model}.o"
        path.write_bytes(archive)
        base.run(["objcopy", "--update-section", f".ctf={path}", obj, wrapped])
        case(f"archive-model-{model}", input_file=wrapped,
             error="CTF data model disagrees with ELF class" if wrong else None)
    member = struct.pack("<Q", len(dictionary) + 8) + dictionary
    member += bytes((-len(member)) % 8)
    archive = struct.pack("<5Q", 0x8B47F2A4D7623EEB, elf_model, 2, 72 + 2 * len(member), 72)
    archive += struct.pack("<4Q", 0, 0, 5, len(member)) + member + member + b".ctf\0two\0"
    path, wrapped = work / "two-dictionaries.ctf", work / "two-dictionaries.o"
    path.write_bytes(archive)
    base.run(["objcopy", "--update-section", f".ctf={path}", obj, wrapped])
    case("low-dictionaries", input_file=wrapped, overrides={"BALD_INTERNAL_CTF_MAX_DICTIONARIES": "1"}, error="dictionary limit")
    case("raised-dictionaries", input_file=wrapped, overrides={"BALD_INTERNAL_CTF_MAX_DICTIONARIES": "2"})
    (work / "results.json").write_text(json.dumps({"passed": results, "failed": []}, indent=2) + "\n")
    print(f"PASS {len(results)} CTF budget/model integration checks; artifacts: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
