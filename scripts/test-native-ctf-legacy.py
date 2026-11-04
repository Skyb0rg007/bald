#!/usr/bin/env python3
"""Independent CTFv1/v2 wire fixtures, checked against GNU-decoded v2 semantics.

GNU's current v1 upgrader has known aborts for some otherwise specified v1
layouts. Every native legacy case is therefore compared with an independently
encoded, equivalent wire-version-3 dictionary decoded by libctf. Optional
--probe-gnu-legacy records direct legacy decoding separately, in subprocesses.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load("legacy_oracle", Path(__file__).with_name("test-native-ctf.py"))
HELPERS = load("legacy_formats", Path(__file__).with_name("test-native-ctf-oracle.py"))


def payload(version, endian, arguments=2, compressed=False):
    strings, offsets = bytearray(b"\0"), {"": 0}
    def name(value):
        if value not in offsets:
            offsets[value] = len(strings)
            strings.extend(value.encode() + b"\0")
        return offsets[value]
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)
    records = bytearray()
    def record(kind, label="", size=0, count=0, extra=b"", root=True):
        info = (kind << (11 if version == 1 else 26)) | (int(root) << (10 if version == 1 else 25)) | count
        sentinel = 0xffff if version == 1 else 0xffffffff
        large = kind in (0, 1, 2, 4, 6, 7, 8) and size >= sentinel
        records.extend(pack("IHH" if version == 1 else "III", name(label), info, sentinel if large else size))
        if large:
            records.extend(pack("II", size >> 32, size & 0xffffffff))
        records.extend(extra)
    def member(label, ty, offset, size):
        if version == 1:
            return pack("IHHII", name(label), ty, 0xa55a, offset >> 32, offset & 0xffffffff) if size >= 8192 else pack("IHH", name(label), ty, offset)
        return pack("IIII", name(label), offset >> 32, ty, offset & 0xffffffff) if size >= 1 << 29 else pack("III", name(label), offset, ty)
    record(1, "int", 4, extra=pack("I", 0x01000020))                         # 1
    record(1, "unsigned int", 4, extra=pack("I", 0x00000020))                # 2
    record(2, "float", 4, extra=pack("I", 0x01000020))                       # 3
    record(3, size=1)                                                        # 4
    record(4, extra=pack("HHI" if version == 1 else "III", 1, 2, 70000))     # 5
    args = [4, 1, 0][:arguments]
    extra = b"".join(pack("H" if version == 1 else "I", arg) for arg in args)
    extra += bytes((2 if version == 1 else 4) * (arguments & 1))
    record(5, size=1, count=arguments, extra=extra)                            # 6
    record(6, "Recursive", 16, 2, member("value", 1, 0, 16) + member("next", 8, 64, 16))  # 7
    record(3, size=7)                                                        # 8
    record(7, "Either", 8, 2, member("integer", 1, 0, 8) + member("real", 3, 0, 8))       # 9
    record(8, "Range", 4, 2, pack("IiIi", name("MIN"), -2147483648, name("MAX"), 2147483647))  # 10
    record(9, "ForwardStruct", 6)                                            # 11
    record(10, "Alias", 1)                                                   # 12
    record(11, size=1)                                                       # 13
    record(12, size=12)                                                      # 14
    record(13, size=8)                                                       # 15
    record(0, root=False)                                                    # 16
    for size, label in [(8191, "BeforeLongMembers"), (8192, "AtLongMembers"), (65534, "BeforeLongSize"), (65535, "AtLongSize"), ((1 << 32) + 32, "BeyondU32")]:
        record(6, label, size, 1, member("tail", 1, size * 8 - 32, size))
    record(4, extra=pack("HHI" if version == 1 else "III", 2, 2, 0xffffffff))
    record(9, "ForwardUnion", 7)
    record(9, "ForwardEnum", 8)
    record(1, "LegacyBits", 4, extra=pack("I", (1 << 24) | (3 << 16) | 5))
    body = bytes(records + strings)
    if compressed:
        import zlib
        body = zlib.compress(body)
    return pack("HBB9I", 0xdff2, version, int(compressed), 0, 0, 0, 0, 0, 0, 0, len(records), len(strings)) + body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--probe-gnu-legacy", action="store_true")
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    reader = BASE.Oracle()
    env = {**os.environ, "BALD_CACHE": "0"}
    passed, failures, gnu_probes = [], [], []
    for version in (1, 3):
        for endian in ("<", ">"):
            for arguments in (1, 2, 3):
                for compressed in (False, True):
                    for elf32 in (False, True):
                        case = f"wire{version}-{'le' if endian == '<' else 'be'}-args{arguments}-z{int(compressed)}-elf{32 if elf32 else 64}"
                        raw = args.work / f"{case}.ctf"
                        obj, candidate, reference = [args.work / f"{case}.{suffix}" for suffix in ("o", "native.o", "reference.o")]
                        raw.write_bytes(payload(version, endian, arguments, compressed))
                        obj.write_bytes(HELPERS.elf_ctf(raw.read_bytes(), elf32))
                        reference.write_bytes(HELPERS.elf_ctf(payload(3, "<", arguments), elf32))
                        candidate.unlink(missing_ok=True)
                        command = [args.bald, "--no-fork", "-r", obj, "-o", candidate]
                        try:
                            BASE.run(command, env=env)
                            BASE.compare(reader, reference, candidate, args.work / case)
                        except Exception as error:
                            failures.append({"case": case, "error": str(error), "command": list(map(str, command))})
                            print("FAIL", case, error, flush=True)
                        else:
                            passed.append(case)
                            print("PASS", case, flush=True)
                        if args.probe_gnu_legacy and not compressed and not elf32:
                            command = [sys.executable, "-c", "import runpy,sys; m=runpy.run_path(sys.argv[1]); m['Oracle']().graph(sys.argv[2])", str(Path(__file__).with_name("test-native-ctf.py")), str(obj)]
                            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
                            gnu_probes.append({"case": case, "returncode": result.returncode, "diagnostic": result.stderr[-500:]})
    report = {"passed": passed, "failures": failures, "gnu_legacy_probes": gnu_probes, "reference": "Independently encoded equivalent wire-version-3 CTF decoded by GNU libctf; all source layouts derive from published ctf.h definitions."}
    (args.work / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
