#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check linked outputs against reference-free consistency rules.

    verify-output.py FILE...            check files
    verify-output.py -- ARGV0 ARGS...   check the file a link with this
                                        command line wrote (hook form)

The hook form is what bald runs when BALD_INTERNAL_VERIFY_OUTPUT names this
script: every link then fails if its output breaks a rule, so any test suite
that links checks its outputs too, for example

    BALD_INTERNAL_VERIFY_OUTPUT=$PWD/scripts/verify-output.py cargo test -p bald

The rules are in elf_verify.py; ELF outputs only for now (other formats
pass). Exit status: 0 clean or not checked, 1 broken rules, 2 unreadable.

A hook-form link with a linker script skips the layout rules a script may
break on purpose (elf_verify.SCRIPT_LAYOUT), and every link skips the rules
that GNU ld's moving of symbols out of removed sections also breaks
(elf_verify.MOVED_SYMBOLS); BALD_VERIFY_STRICT=1 keeps them all.
BALD_VERIFY_SKIP is a comma-separated list of further rules to ignore,
BALD_VERIFY_LOG names a file that gets one JSON line per checked output, and
BALD_VERIFY_KEEP names a directory that keeps a copy of each rejected output.
"""

import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elf_verify  # noqa: E402
from linker_args import flavor_of, output_path  # noqa: E402


SCRIPT_OPTIONS = ("-T", "--script", "-dT", "--default-script")


def scripted(args):
    for a in args:
        if a in SCRIPT_OPTIONS or a.startswith(("--script=", "--default-script=")):
            return True
        # -Tfile, but not -Ttext=/-Tdata=/-Tbss= (section addresses).
        if a.startswith("-T") and not a.startswith(("-Ttext", "-Tdata", "-Tbss")):
            return True
    return False


def verify(path, command=None):
    skip = set(filter(None, os.environ.get("BALD_VERIFY_SKIP", "").split(",")))
    if os.environ.get("BALD_VERIFY_STRICT") != "1":
        skip |= elf_verify.MOVED_SYMBOLS
        if command and scripted(command[1:]):
            skip |= elf_verify.SCRIPT_LAYOUT
    try:
        problems = elf_verify.check(path)
    except OSError as e:
        print(f"verify-output: cannot read {path}: {e}", file=sys.stderr)
        return 2
    if problems is None:
        return 0
    problems = [(rule, msg) for rule, msg in problems if rule not in skip]
    log = os.environ.get("BALD_VERIFY_LOG")
    if log:
        with open(log, "a") as f:
            f.write(json.dumps({"output": path, "command": command,
                                "problems": problems}) + "\n")
    keep = os.environ.get("BALD_VERIFY_KEEP")
    if keep and problems:
        os.makedirs(keep, exist_ok=True)
        base = os.path.join(keep, f"{os.getpid()}-{os.path.basename(path)}")
        shutil.copyfile(path, base)
        with open(base + ".json", "w") as f:
            json.dump({"output": path, "cwd": os.getcwd(), "command": command,
                       "problems": problems}, f, indent=1)
    for rule, msg in problems:
        print(f"verify-output: {path}: [{rule}] {msg}", file=sys.stderr)
    return 1 if problems else 0


def main(argv):
    if argv[:1] == ["--"]:
        if len(argv) < 2:
            sys.exit("verify-output: -- needs the linker's argv0")
        argv0, args = argv[1], argv[2:]
        path = output_path(flavor_of(argv0, args), args, os.getcwd())
        if path is None or not os.path.isfile(path):
            return 0
        return verify(path, [argv0, *args])
    if not argv:
        sys.exit(__doc__)
    return max(verify(p) for p in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
