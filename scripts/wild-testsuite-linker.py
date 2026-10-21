#!/usr/bin/env python3
"""Bald standing in for `wild` under Wild's integration tests.

scripts/difftest-wild-testsuite.py installs a shim in place of the `wild`
binary its tests were built against; the shim runs this with
BALD_WILD_BALD (the Bald binary) and BALD_WILD_REAL (the real wild, for
the save-dir mechanics of the Rust tests) set. This:

  - leaves `WILD_SAVE_DIR` input capture to the real wild, which saves and
    with WILD_SAVE_SKIP_LINKING stops there;
  - drops the arguments only wild takes from the harness (`-flavor gnu`,
    `--validate-output`, `--write-layout`, `--write-trace`);
  - runs Bald as `ld`, its GNU ld mode;
  - when the harness asked for a layout, writes OUTPUT.layout from Bald's
    link map: linker-diff needs that file (wild's linker-layout format,
    where each input section's output range is keyed by section index) to
    match the functions in the two outputs.
"""

import bisect
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

WILD_ONLY_FLAGS = {"--validate-output", "--write-layout", "--write-trace"}


def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def postcard_bytes(data):
    return varint(len(data)) + data


def elf_sections(data):
    """(name, allocated) by section index, or None for anything that is not
    ELF64 LE."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if shoff == 0:
        return []
    if shnum == 0:
        shnum, = struct.unpack_from("<Q", data, shoff + 0x20)
    if shstrndx == 0xFFFF:
        shstrndx, = struct.unpack_from("<I", data, shoff + 0x28)
    headers = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    strtab = headers[shstrndx][4]
    names = []
    for header in headers:
        start = strtab + header[0]
        names.append((data[start:data.index(b"\0", start)].decode("utf-8", "replace"),
                      bool(header[2] & 2)))
    return names


def archive_members(data):
    """identifier -> (start, end) of each member's contents, GNU and BSD names."""
    members, longnames, offset = {}, b"", 8
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        name = header[:16].rstrip(b" ")
        size = int(header[48:58].strip() or 0)
        start, end = offset + 60, offset + 60 + size
        if name == b"//":
            longnames = data[start:end]
        elif name not in (b"/", b"/SYM64/", b"__.SYMDEF", b"__.SYMDEF SORTED"):
            if name.startswith(b"#1/"):
                length = int(name[3:])
                name, start = data[start:start + length].rstrip(b"\0"), start + length
            elif name.startswith(b"/") and name[1:].isdigit():
                at = int(name[1:])
                name = longnames[at:longnames.index(b"\n", at)]
            name = name.rstrip(b"/")
            members.setdefault(name, []).append((start, end))
        offset = end + (end & 1)
    return members


def map_entries(text):
    """(file, section name, address, size) for each input section in a map."""
    entries, pending = [], None
    for line in text.splitlines():
        match = re.match(r"^\s+(\S+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S.*)$", line)
        if match:
            entries.append((match.group(4), match.group(1), int(match.group(2), 16),
                            int(match.group(3), 16)))
            pending = None
            continue
        match = re.match(r"^\s+(\.\S+)$", line)
        if match:
            pending = match.group(1)
            continue
        match = re.match(r"^\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S.*)$", line)
        if match and pending:
            entries.append((match.group(3), pending, int(match.group(1), 16),
                            int(match.group(2), 16)))
        pending = None
    return entries


def write_layout(map_text, output, cwd):
    entries = [entry for entry in map_entries(map_text)
               if entry[3] and not entry[0].startswith("<") and entry[0] != "linker stubs"]
    # Bald's map gives a section's input size even where relaxation (RISC-V,
    # LoongArch) shrank it, so a range can run into the next one: end each
    # where the next begins. .tbss takes no address space and is left out.
    starts = sorted({address for _, section, address, _ in entries
                     if not section.startswith(".tbss")})
    files = {}
    for file_name, section, address, size in entries:
        following = bisect.bisect_right(starts, address)
        if following < len(starts) and not section.startswith(".tbss"):
            size = min(size, starts[following] - address)
        files.setdefault(file_name, []).append((section, address, size))
    encoded = bytearray()
    count = 0
    for file_name, placed in files.items():
        member = re.match(r"^(.*)\(([^()]*)\)$", file_name)
        path = member.group(1) if member else file_name
        try:
            data = (cwd / path).read_bytes()
        except OSError:
            continue
        entry = None
        if member:
            ranges = archive_members(data).get(member.group(2).encode())
            if not ranges:
                continue
            # A name several members share: the first. Bald's map does not say which.
            entry = ranges[0]
            data = data[entry[0]:entry[1]]
        names = elf_sections(data)
        if names is None:
            continue
        # Same-named sections of one file are taken in index order, as Bald
        # lists them. Like wild's, the layout covers allocated sections only.
        by_name = {}
        for index, (name, allocated) in enumerate(names):
            if allocated:
                by_name.setdefault(name, []).append(index)
        sections = [None] * len(names)
        for section, address, size in placed:
            candidates = by_name.get(section)
            if candidates:
                sections[candidates.pop(0)] = (address, address + size)
        encoded += postcard_bytes(str(cwd / path).encode())
        if entry is None:
            encoded += b"\0"
        else:
            encoded += b"\1" + varint(entry[0]) + varint(entry[1]) + \
                postcard_bytes(member.group(2).encode())
        encoded += varint(len(sections))
        for mem_range in sections:
            encoded += b"\0" if mem_range is None else \
                b"\1" + varint(mem_range[0]) + varint(mem_range[1])
        encoded += b"\0"
        count += 1
    # Layout { files, metrics: Metrics { thunk_count } }.
    Path(str(output) + ".layout").write_bytes(varint(count) + bytes(encoded) + varint(0))


def main():
    bald, real = os.environ["BALD_WILD_BALD"], os.environ["BALD_WILD_REAL"]
    args = sys.argv[1:]
    if os.environ.get("WILD_SAVE_DIR"):
        if os.environ.get("WILD_SAVE_SKIP_LINKING"):
            os.execv(real, [real, *args])
        subprocess.run([real, *args], env=dict(os.environ, WILD_SAVE_SKIP_LINKING="1"),
                       check=False)
    layout = "--write-layout" in args or os.environ.get("WILD_WRITE_LAYOUT")
    kept, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg == "-flavor":
            skip = True
        elif arg not in WILD_ONLY_FLAGS:
            kept.append(arg)
    env = {k: v for k, v in os.environ.items() if not k.startswith("WILD_")}
    env.setdefault("BALD_CACHE", "0")
    output, map_file = "a.out", None
    for index, arg in enumerate(kept):
        if arg == "-o" and index + 1 < len(kept):
            output = kept[index + 1]
        elif arg.startswith("-o") and len(arg) > 2 and not arg.startswith("-o="):
            output = arg[2:]
        elif arg in ("-Map", "--Map") and index + 1 < len(kept):
            map_file = kept[index + 1]
        elif re.match(r"^--?Map=", arg):
            map_file = arg.split("=", 1)[1]
    relocatable = any(arg in ("-r", "--relocatable", "-i") for arg in kept)
    extra = []
    if layout and not relocatable and map_file is None:
        map_file = f"{output}.bald-map"
        extra = [f"-Map={map_file}"]
    result = subprocess.run(["ld", *kept, *extra], executable=bald, env=env, check=False)
    if result.returncode == 0 and layout and relocatable:
        # ET_REL addresses are not final; there is no address placement map.
        # Supply an explicitly empty layout so structural comparison can run.
        write_layout("", Path(output), Path.cwd())
    if result.returncode == 0 and layout and not relocatable:
        cwd = Path.cwd()
        write_layout((cwd / map_file).read_text(errors="replace"), cwd / output, cwd)
        if extra:
            (cwd / map_file).unlink(missing_ok=True)
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
