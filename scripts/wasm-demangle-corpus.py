#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Recheck wasm-ld's C++ spellings over the GNU demangler's name corpus.

Requires zstd and the pinned reference wasm-ld. --update writes a refreshed
compressed snapshot; by default compare it with the committed snapshot.
Every symbol defines one empty function in a generated relocatable module.
The final link's name section supplies the reference demangling, including
rejected mangled names, without depending on a host c++filt version.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile

from reference_lld import reference_lld

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / 'crates/bald-itanium-demangle/tests/data'
CORPUS = DATA / 'wasm-ld-23.tsv.zst'


def uleb(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def blob(data):
    return uleb(len(data)) + data


def section(kind, payload):
    return bytes([kind]) + blob(payload)


def read(data, pos):
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, pos


def function_names(data):
    pos = 8
    while pos < len(data):
        kind = data[pos]
        size, pos = read(data, pos + 1)
        end = pos + size
        if kind == 0:
            size, cursor = read(data, pos)
            label = data[cursor:cursor + size]
            cursor += size
            while label == b'name' and cursor < end:
                kind = data[cursor]
                size, cursor = read(data, cursor + 1)
                stop = cursor + size
                if kind == 1:
                    count, cursor = read(data, cursor)
                    names = {}
                    for _ in range(count):
                        index, cursor = read(data, cursor)
                        size, cursor = read(data, cursor)
                        names[index] = data[cursor:cursor + size].decode()
                        cursor += size
                    return names
                cursor = stop
        pos = end
    raise ValueError('reference output has no function names')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--update', action='store_true')
    args = parser.parse_args()
    source = subprocess.check_output(['zstd', '-dc', DATA / 'libiberty.tsv.zst']).decode()
    symbols = [line.split('\t', 1)[0] for line in source.splitlines()]
    symtab = b''.join(bytes([0, 4]) + uleb(i) + blob(n.encode()) for i, n in enumerate(symbols))
    module = (b'\0asm\1\0\0\0' + section(1, b'\1\x60\0\0') +
              section(3, uleb(len(symbols)) + bytes(len(symbols))) +
              section(10, uleb(len(symbols)) + b'\2\0\x0b' * len(symbols)) +
              section(0, blob(b'linking') + b'\2\10' + blob(uleb(len(symbols)) + symtab)))
    with tempfile.TemporaryDirectory(prefix='wasm-demangle-') as temp:
        obj, output = Path(temp) / 'names.o', Path(temp) / 'names.wasm'
        obj.write_bytes(module)
        subprocess.run([reference_lld('wasm-ld'), '--no-entry', '--no-gc-sections',
                        obj, '-o', output], check=True)
        names = function_names(output.read_bytes())
    # wasm-ld places __wasm_call_ctors before the input functions.
    assert names[0] == '__wasm_call_ctors' and len(names) == len(symbols) + 1
    text = ''.join(f'{symbol}\t{names[i + 1]}\n' for i, symbol in enumerate(symbols)).encode()
    if args.update:
        subprocess.run(['zstd', '-q', '-19', '-f', '-o', CORPUS], input=text, check=True)
    else:
        expected = subprocess.check_output(['zstd', '-dc', CORPUS])
        if expected != text:
            raise SystemExit('reference spellings differ from the committed corpus')
    print(f'{len(symbols)} names match wasm-ld')


if __name__ == '__main__':
    main()
