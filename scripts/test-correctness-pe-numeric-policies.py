#!/usr/bin/env python3
"""F345–F349: independently decoded PE headers against GNU and LLVM drivers."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile

from reference_lld import reference_lld_dir

binary = Path(sys.argv[1]).absolute()
refs = [("ld", "x86_64-w64-mingw32-ld"), ("ld.lld", str(reference_lld_dir() / "ld.lld"))]
# OS/image/subsystem versions, stack/heap sizes, and selected Characteristics.
def headers(path):
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 60)[0]
    optional = pe + 24
    versions = struct.unpack_from("<6H", data, optional + 40)
    sizes = struct.unpack_from("<4Q", data, optional + 72)
    chars = struct.unpack_from("<H", data, pe + 22)[0] & (0x4 | 0x8 | 0x200)
    dll_chars = struct.unpack_from("<H", data, optional + 70)[0] & 0x8000
    debug = struct.unpack_from("<II", data, optional + 112 + 6 * 8)
    return versions, sizes, chars, dll_chars, bool(debug[0] and debug[1])

cases = [[], ["--stack=0x200000,0x2000", "--stack=0x300000"],
         ["--heap=0x200000,0x2000", "--heap=0x300000"],
         ["--subsystem=console:6.1", "--subsystem=windows"],
         ["--subsystem=console:010.1"], ["--subsystem=console:3."],
         ["--major-os-version=010"], ["--major-os-version=65536"],
         ["--major-image-version=65537"], ["--major-os-version=+7"],
         ["--stack=+0x300000"], ["--image-base=+0x150000000"],
         ["--major-os-version=7 "], ["--heap=0x300000 "],
         ["--stack=\u00a032768"], ["--file-alignment=512\u2003"]]
pairs = 0
with tempfile.TemporaryDirectory(prefix="bald-pe-numeric-") as directory:
    directory = Path(directory)
    source = directory / "entry.c"
    source.write_text("void mainCRTStartup(void) {}\n")
    obj = directory / "entry.o"
    subprocess.run(["clang", "--target=x86_64-windows-gnu", "-c", str(source), "-o", str(obj)], check=True)
    pairs = 0
    for name, reference in refs:
        candidate = directory / name
        candidate.symlink_to(binary)
        for index, flags in enumerate(cases):
            if name == "ld" and index >= 12:
                continue  # Host binutils predates the report's 2.44 whitespace grammar.
            results = []
            for tool_index, tool in enumerate([str(candidate), reference]):
                output = directory / f"{name}-{index}-{tool_index}.exe"
                args = [tool, "-m", "i386pep", "--entry=mainCRTStartup", str(obj), *flags, "-o", str(output)]
                result = subprocess.run(args, capture_output=True, env=dict(os.environ, BALD_CACHE="off"))
                results.append((result.returncode == 0, headers(output) if result.returncode == 0 else None))
                if result.returncode:
                    assert not output.exists(), (args, result.stderr)
            assert results[0] == results[1], (name, flags, results)
            pairs += 1
            pairs += 1
print(f"PE numeric policies: {pairs} differential pairs passed")
