#!/usr/bin/env python3
"""Check that bald's fast relinks match full links, for any link.

    BALD_INTERNAL_VERIFY_OUTPUT=$PWD/scripts/verify-relink.py cargo test -p bald

bald runs the program named by BALD_INTERNAL_VERIFY_OUTPUT after every
successful link, with `-- ARGV0 ARGS...` (see verify-output.py). This hook
replays that link privately and holds bald to its contract
(docs/compatibility.md, "Fast paths are taken only when the result is
byte-identical to a full relink"):

  1. link through a fresh cache (a full link that records the cache);
  2. relink unchanged: the null path, which must equal a scratch link;
  3. flip bytes inside an input object's code or data, away from every
     relocation (an edit the shape-preserving patcher takes), relink, and
     compare with a scratch link of the edited inputs;
  4. a second such edit on top of the first, likewise.

A scratch link runs with BALD_CACHE=0 and otherwise the same arguments, so
an `--incremental` link is compared with a scratch `--incremental` link.
Before anything is compared, two scratch links must agree; a command whose
own full links differ is reported as nondeterministic.

The replay writes only under its own work directory: the output is
redirected and edited objects are copies. Commands that write other files
(map and dependency files, import libraries, PDBs,
reproduce archives) are skipped, so the test's own files are never touched.

Environment:
  BALD_RELINK_INCREMENTAL=1  also replay ELF links with `--incremental`
                             added, which exercises the resizing patcher
  BALD_RELINK_SAMPLE=N       replay only about one link in N (by command)
  BALD_RELINK_LOG=FILE       one JSON line per replayed link: the path each
                             relink took (null, patch, full) and the result
  BALD_RELINK_KEEP=DIR       keep each failing replay's work directory
Exit status: 0 consistent or skipped, 1 a mismatch.
"""

import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from linker_args import flavor_of, output_path, redirect  # noqa: E402

# Options that write a file besides the output. (GCC's `-plugin` is allowed:
# its resolution file is a temporary GCC itself writes and removes.)
SIDE_OUTPUTS = (
    "-Map", "-M", "--print-map", "--dependency-file", "--reproduce", "--out-implib",
    "-dependency_info", "-map", "--why-extract", "--trace-symbol",
    "--write-", "-save-temps", "--save-temps", "--emit-relocs-to",
)
PE_SIDE_OUTPUTS = ("/implib:", "-implib:", "/pdb:", "-pdb:", "/map", "-map", "/lldmap",
                   "/reproduce", "/def:", "-def:")
# Options whose output legitimately differs between two full links, or
# holds its own path (an S-record header names the file, as objcopy's does).
UNSTABLE = ("--build-id=uuid", "--insert-timestamp", "/timestamp", "-timestamp",
            "--oformat=srec", "--oformat=symbolsrec")


class Skip(Exception):
    pass


def skipped(args):
    for a in args:
        low = a.lower()
        if any(a == s or a.startswith(s + "=") or (s.startswith("--write-") and a.startswith(s))
               for s in SIDE_OUTPUTS):
            return f"side output {a}"
        if low.startswith(PE_SIDE_OUTPUTS):
            return f"side output {a}"
        if any(u in low for u in UNSTABLE):
            return f"unstable output {a}"
        if a.startswith("-Map=") or a.startswith("--Map="):
            return f"side output {a}"
    return None


def elf_rel(path):
    """(little-endian, 64-bit) when `path` is an ELF relocatable object."""
    try:
        with open(path, "rb") as f:
            head = f.read(18)
    except OSError:
        return None
    if len(head) < 18 or head[:4] != b"\x7fELF":
        return None
    little = head[5] == 1
    e_type = struct.unpack("<H" if little else ">H", head[16:18])[0]
    return (little, head[4] == 2) if e_type == 1 else None


# Sections whose contents the linker reads, where a flipped byte is a
# malformed input rather than an edit.
PARSED = (".eh_frame", ".gcc_except_table", ".note", ".init_array", ".fini_array",
          ".preinit_array", ".ctors", ".dtors", ".tm_clone_table", ".sframe", ".debug",
          ".stapsdt", ".gnu")


def editable_ranges(data, little, wide):
    """(offset, size, code) of each allocated PROGBITS section's bytes, and
    the file offsets relocations touch, so an edit can avoid them."""
    end = "<" if little else ">"
    if wide:
        shoff, = struct.unpack_from(end + "Q", data, 0x28)
        shentsize, shnum = struct.unpack_from(end + "HH", data, 0x3A)
    else:
        shoff, = struct.unpack_from(end + "I", data, 0x20)
        shentsize, shnum = struct.unpack_from(end + "HH", data, 0x2E)
    if wide:
        shstrndx, = struct.unpack_from(end + "H", data, 0x3E)
    else:
        shstrndx, = struct.unpack_from(end + "H", data, 0x32)
    headers = []
    for i in range(shnum):
        at = shoff + i * shentsize
        if wide:
            name, kind, flags, _addr, off, size, _link, info, _align, entsize = \
                struct.unpack_from(end + "IIQQQQIIQQ", data, at)
        else:
            name, kind, flags, _addr, off, size, _link, info, _align, entsize = \
                struct.unpack_from(end + "IIIIIIIIII", data, at)
        headers.append((kind, flags, off, size, info, entsize, name))
    names = headers[shstrndx][2] if shstrndx < len(headers) else 0

    def name_of(offset):
        return data[names + offset:data.index(b"\0", names + offset)].decode("latin-1")

    touched = {}
    for kind, _flags, off, size, info, entsize, _name in headers:
        if kind not in (4, 9) or not entsize or info >= len(headers):
            continue
        target = headers[info][2]
        for j in range(size // entsize):
            if wide:
                r_offset, = struct.unpack_from(end + "Q", data, off + j * entsize)
            else:
                r_offset, = struct.unpack_from(end + "I", data, off + j * entsize)
            touched.setdefault(info, set()).add(target + r_offset)
    ranges = []
    for index, (kind, flags, off, size, _info, _entsize, name) in enumerate(headers):
        # Code or ordinary data: PROGBITS, SHF_ALLOC, not SHF_MERGE (strings
        # move), at least a word, and none of the tables a linker parses.
        if (kind == 1 and flags & 0x2 and not flags & 0x10 and size >= 4
                and not name_of(name).startswith(PARSED)):
            ranges.append((off, size, bool(flags & 0x4), touched.get(index, set())))
    return ranges


def edit_object(source, target, rng):
    """Copy `source` to `target` with one byte flipped away from relocations.
    False when the object has no such byte."""
    kind = elf_rel(source)
    data = bytearray(open(source, "rb").read())
    choices = []
    if kind:
        for off, size, code, touched in editable_ranges(bytes(data), *kind):
            for at in range(off, off + size):
                if not any(t - 8 <= at < t + 8 for t in touched):
                    choices.append((code, at))
    if not choices:
        return False
    code = [at for is_code, at in choices if is_code]
    at = rng.choice(code or [at for _, at in choices])
    data[at] ^= rng.choice((0x01, 0x10, 0x40))
    with open(target, "wb") as f:
        f.write(data)
    return True


def run(argv0, args, cwd, cache, timeout=300):
    env = dict(os.environ)
    env.pop("BALD_INTERNAL_VERIFY_OUTPUT", None)
    env["BALD_CACHE"] = cache
    try:
        return subprocess.run([argv0, *args], cwd=cwd, env=env, capture_output=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([argv0], -9, b"", b"timeout")


def verdict(stderr):
    text = stderr.decode("utf-8", "replace")
    if "bald: null-link" in text:
        return "null"
    if "bald: patch-link" in text:
        return "patch"
    return "full"


def replay(argv0, args, cwd, flavor, work, rng, record):
    # Same file names: one can reach the output (the VERDEF base name of a
    # library linked without -soname).
    name = os.path.basename(output_path(flavor, args, cwd) or "out")
    os.makedirs(os.path.join(work, "cached"))
    os.makedirs(os.path.join(work, "full"))
    output = os.path.join(work, "cached", name)
    scratch_out = os.path.join(work, "full", name)
    cache = os.path.join(work, "cache")
    stats = ["--stats"] if flavor != "lld-link" else []
    cached_args, _ = redirect(flavor, args, output)
    scratch_args, _ = redirect(flavor, args, scratch_out)

    def scratch(arguments):
        result = run(argv0, arguments, cwd, "0")
        if result.returncode:
            raise Skip("scratch link failed: " + result.stderr.decode("utf-8", "replace")[-300:])
        with open(scratch_out, "rb") as f:
            return f.read()

    first = scratch(scratch_args)
    if scratch(scratch_args) != first:
        if "-plugin" in args:
            # GCC's LTO plugin names its temporaries randomly.
            raise Skip("plugin LTO output is not reproducible")
        return "two full links of the same command differ (nondeterministic output)"

    def step(name, arguments_cached, arguments_scratch, expected=None):
        # A full link of the same inputs first: it decides what is expected.
        fresh = expected if expected is not None else scratch(arguments_scratch)
        result = run(argv0, stats + arguments_cached, cwd, cache)
        if result.returncode:
            text = result.stderr.decode("utf-8", "replace")
            with open(os.path.join(work, "failed-step.txt"), "w") as f:
                f.write(f"{name}\n{json.dumps(stats + arguments_cached)}\n{text}")
            errors = [line for line in text.splitlines() if "error" in line]
            return f"{name}: the cached link failed where a full link succeeded: " + \
                (errors[0] if errors else text[-400:])
        entry = {"step": name, "path": verdict(result.stderr)}
        declined = next((line for line in result.stderr.decode("utf-8", "replace").splitlines()
                         if "fast relink declined" in line), None)
        if declined:
            entry["declined"] = declined.split("declined:", 1)[1].strip()[:160]
        record["steps"].append(entry)
        with open(output, "rb") as f:
            got = f.read()
        if got != fresh:
            return (f"{name}: the {verdict(result.stderr)} relink differs from a full link "
                    f"({len(got)} vs {len(fresh)} bytes, sha "
                    f"{hashlib.sha256(got).hexdigest()[:12]} vs "
                    f"{hashlib.sha256(fresh).hexdigest()[:12]})")
        return None

    problem = step("warm", cached_args, scratch_args, first)
    problem = problem or step("unchanged", cached_args, scratch_args, first)
    if problem:
        return problem
    # Edit copies of the direct object inputs, in place of the originals.
    objects = [i for i, a in enumerate(args) if not a.startswith("-")
               and elf_rel(os.path.join(cwd, a))]
    if not objects:
        record["edits"] = 0
        return None
    copies = {}
    for n, i in enumerate(objects):
        copy = os.path.join(work, f"in{n}-{os.path.basename(args[i])}")
        shutil.copyfile(os.path.join(cwd, args[i]), copy)
        copies[i] = copy
    edited = list(args)
    for i, copy in copies.items():
        edited[i] = copy
    # The copies are new paths: link them once through the cache first.
    edited_cached, _ = redirect(flavor, edited, output)
    edited_scratch, _ = redirect(flavor, edited, scratch_out)
    problem = step("copied", edited_cached, edited_scratch)
    if problem:
        return problem
    record["edits"] = 0
    # The program's own objects, not the C runtime's.
    own = [i for i in copies if not os.path.basename(args[i]).startswith("crt")] or list(copies)
    for name in ("edit", "second edit"):
        index = rng.choice(own)
        source = copies[index]
        temp = source + ".edit"
        if not edit_object(source, temp, rng):
            break
        os.replace(temp, source)
        record["edits"] += 1
        problem = step(name, edited_cached, edited_scratch)
        if problem:
            return problem
    return None


def main(argv):
    if len(argv) < 3 or argv[1] != "--":
        raise SystemExit(__doc__)
    argv0, args = argv[2], argv[3:]
    cwd = os.getcwd()
    flavor = flavor_of(argv0, args)
    log = os.environ.get("BALD_RELINK_LOG")
    identity = hashlib.sha256("\0".join([cwd, argv0, *args]).encode()).digest()
    sample = int(os.environ.get("BALD_RELINK_SAMPLE", "1") or 1)
    if sample > 1 and identity[0] % sample:
        return 0
    reason = skipped(args)
    if reason is None and output_path(flavor, args, cwd) is None:
        reason = "no output file"
    variants = [args]
    if os.environ.get("BALD_RELINK_INCREMENTAL") == "1" and flavor == "ld.lld" \
            and "--incremental" not in args and "-r" not in args:
        variants.append(["--incremental", *args])
    status = 0
    for variant in variants:
        record = {"cwd": cwd, "command": [argv0, *variant], "steps": []}
        if reason:
            record["skipped"] = reason
        else:
            rng = random.Random(identity)
            work = tempfile.mkdtemp(prefix="bald-relink-")
            try:
                problem = replay(argv0, variant, cwd, flavor, work, rng, record)
            except Skip as skip:
                problem = None
                record["skipped"] = str(skip)
            if problem:
                record["problem"] = problem
                print(f"verify-relink: {' '.join(variant)[:300]}\nverify-relink: {problem}",
                      file=sys.stderr)
                keep = os.environ.get("BALD_RELINK_KEEP")
                if keep:
                    os.makedirs(keep, exist_ok=True)
                    target = os.path.join(keep, os.path.basename(work))
                    shutil.copytree(work, target, symlinks=True)
                    with open(os.path.join(target, "command.json"), "w") as f:
                        json.dump(record, f, indent=1)
                status = 1
            shutil.rmtree(work, ignore_errors=True)
        if log:
            with open(log, "a") as f:
                f.write(json.dumps(record) + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
