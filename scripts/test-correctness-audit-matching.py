#!/usr/bin/env python3
"""Complete-link relative reports.

BALD_TEST_FORMAT=elf|pe restricts standalone runs. --reference-only qualifies
fixtures before a candidate build.
"""
import argparse
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from reference_lld import reference_lld

PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument('binary', type=Path)
PARSER.add_argument('--reference-only', action='store_true')
ARGS = PARSER.parse_args()
BINARY = ARGS.binary.resolve()
FORMAT = os.environ.get('BALD_TEST_FORMAT')
assert FORMAT in (None, 'elf', 'pe'), FORMAT
ENV = {**os.environ, 'BALD_CACHE': 'off', 'LC_ALL': 'C.UTF-8'}
PAIRS = 0


def run(argv, directory, env=None, success=True):
    result = subprocess.run(list(map(str, argv)), cwd=directory, env=env or ENV,
                            capture_output=True, timeout=60)
    if success:
        assert result.returncode == 0, (argv, result.stdout, result.stderr)
    return result


def reference(mode):
    return 'ld' if mode == 'ld' else reference_lld(mode)


def tools(directory, mode):
    ref = reference(mode)
    if ARGS.reference_only:
        return [ref, ref]
    path = directory / mode
    path.symlink_to(BINARY)
    return [path, ref]


def relative_reports(directory):
    global PAIRS
    directory.mkdir()
    for bits, target, word in [(64, 'x86_64-linux-gnu', '.quad'), (32, 'i386-linux-gnu', '.long')]:
        source = directory / f'rel{bits}.s'
        source.write_text(f'.data\n.p2align {3 if bits == 64 else 2}\n.globl ptr\nptr: {word} target+7\n{word} target+19\n.globl target\n.hidden target\ntarget: {word} 0\n')
        obj = directory / f'rel{bits}.o'
        run(['clang', f'--target={target}', '-c', source, '-o', obj], directory)
        candidate = directory / f'candidate{bits}'
        candidate.mkdir()
        for index, tool in enumerate(tools(candidate, 'ld')):
            for packed in [False, True]:
                out = directory / f'rel{bits}-{index}-{packed}.so'
                flags = ['-z', 'pack-relative-relocs'] if packed else []
                result = run([tool, '-m', 'elf_x86_64' if bits == 64 else 'elf_i386', '-shared',
                              '-z', 'report-relative-reloc', *flags, obj, '-o', out], directory)
                text = (result.stdout + result.stderr).decode()
                lines = [line for line in text.splitlines() if 'RELATIVE (offset:' in line]
                assert len(lines) == 2, (out, text)
                assert all("against 'target' for section '.data'" in line for line in lines), text
                assert all(('addend:' in line) == (bits == 64) for line in lines), text
                if packed:
                    assert {int(re.search(r'offset: (0x[0-9a-f]+)', line)[1], 16) for line in lines} == relr_offsets(out, bits), text
            PAIRS += 1


def relr_offsets(path, bits):
    data = path.read_bytes()
    if bits == 64:
        table = struct.unpack_from('<Q', data, 40)[0]
        size, count = struct.unpack_from('<HH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, table + size * i) for i in range(count)]
    else:
        table = struct.unpack_from('<I', data, 32)[0]
        size, count = struct.unpack_from('<HH', data, 46)
        headers = [struct.unpack_from('<IIIIIIIIII', data, table + size * i) for i in range(count)]
    records = next(h for h in headers if h[1] == 19)
    word = bits // 8
    entries = struct.iter_unpack('<Q' if bits == 64 else '<I', data[records[4]:records[4] + records[5]])
    addresses, base = set(), 0
    for (entry,) in entries:
        if entry & 1:
            addresses.update(base + (bit - 1) * word for bit in range(1, bits) if entry & (1 << bit))
            base += (bits - 1) * word
        else:
            addresses.add(entry)
            base = entry + word
    return addresses


with tempfile.TemporaryDirectory(prefix='bald-audit-matching-') as tmp:
    work = Path(tmp)
    if FORMAT in (None, 'elf'):
        relative_reports(work / 'relative')
print(f'PASS: {PAIRS} report reference comparisons')
