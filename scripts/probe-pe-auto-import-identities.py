#!/usr/bin/env python3
"""Compare complete MinGW PE links for byte and delimiter-bearing data names.

Usage: source /workspace/tooling/bald-env.sh
       python scripts/probe-pe-auto-import-identities.py BALD_PE WORKDIR > results.json
Requires clang, llvm-dlltool, lld-link on PATH. Does not change production code.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

binary = Path(sys.argv[1]).resolve()
root = Path(sys.argv[2]).resolve()
root.mkdir(parents=True, exist_ok=True)


def run(args):
    p = subprocess.run(list(map(str, args)), capture_output=True)
    return dict(rc=p.returncode, stdout=p.stdout.decode('utf8', 'backslashreplace'),
                stderr=p.stderr.decode('utf8', 'backslashreplace'))


def imports(path):
    """Decode PE import identities independently, preserving their exact bytes."""
    b = path.read_bytes()
    pe = struct.unpack_from('<I', b, 0x3c)[0]
    n, opt_size = struct.unpack_from('<H', b, pe + 6)[0], struct.unpack_from('<H', b, pe + 20)[0]
    opt = pe + 24
    assert struct.unpack_from('<H', b, opt)[0] == 0x20b
    sections = [struct.unpack_from('<IIII', b, opt + opt_size + i*40 + 8) for i in range(n)]

    def offset(rva):
        for size, va, raw_size, raw in sections:
            if va <= rva < va + max(size, raw_size):
                assert rva - va < raw_size
                return raw + rva - va
        raise AssertionError(f'unmapped RVA {rva:x}')

    def string(rva):
        at = offset(rva)
        return b[at:b.index(0, at)]

    rva = struct.unpack_from('<I', b, opt + 120)[0]
    result = []
    at = offset(rva)
    while any(b[at:at+20]):
        ilt, _, _, dll, iat = struct.unpack_from('<IIIII', b, at)
        assert ilt and iat
        thunk = offset(ilt)
        while (value := struct.unpack_from('<Q', b, thunk)[0]):
            assert value < 1 << 63
            result.append(dict(dll_hex=string(dll).hex(), name_hex=string(value + 2).hex()))
            thunk += 8
        at += 20
    return result


rows = []
for arch in ['x86_64', 'aarch64']:
    for route in ['auto', 'direct', 'msvc']:
        src = root / f'{arch}-{route}.s'
        symbol = ('__imp_' if route == 'direct' else '') + 'dXXXXXXX'
        src.write_text('.text\n.globl entry, _pei386_runtime_relocator\nentry: ret\n'
                       '_pei386_runtime_relocator: ret\n.data\n.quad ' + symbol + '\n')
        template = src.with_suffix('.obj')
        assert run(['clang', '-target', arch+'-windows-msvc', '-c', src, '-o', template])['rc'] == 0
        for key, name in [('ascii', b'dabcdefg'), ('utf8', b'd\xc3\xa9abcde'),
                          ('ff', b'd\xffabcdef'), ('c3', b'd\xc3abcdef'),
                          ('space', b'd abcdxx'), ('equal', b'd=abcdxx'),
                          ('equal_first', b'=dabcdef'), ('equal_twice', b'd==abcxx'),
                          ('tab', b'd\tabcdxx')]:
            case = root / f'{arch}-{route}-{key}'
            case.mkdir(exist_ok=True)
            inp = case / 'input.obj'
            original = template.read_bytes()
            assert original.count(b'dXXXXXXX') == 1 and len(name) == 8
            inp.write_bytes(original.replace(b'dXXXXXXX', name))
            definition, lib = case/'input.def', case/'provider.lib'
            definition.write_bytes(b'LIBRARY provider.dll\nEXPORTS\n"'+name+b'" DATA\n')
            made = run(['llvm-dlltool', '-m', {'x86_64':'i386:x86-64', 'aarch64':'arm64'}[arch],
                        '-d', definition, '-l', lib])
            assert made['rc'] == 0, made
            flags = ['/entry:entry', '/subsystem:console',
                     '/opt:noref,noicf', '/timestamp:0', inp, lib]
            if route != 'msvc':
                flags.append('/lldmingw')
            row = dict(arch=arch, route=route, key=key, name_hex=name.hex())
            for label, exe in [('reference', 'lld-link'), ('candidate', binary)]:
                output = case / (label+'.exe')
                output.unlink(missing_ok=True)
                row[label] = run([exe, *flags, '/out:'+str(output)])
                row[label]['output_exists'] = output.exists()
                if row[label]['rc'] == 0:
                    row[label]['imports'] = imports(output)
                    assert row[label]['imports'] == [dict(dll_hex=b'provider.dll'.hex(), name_hex=name.hex())]
            rows.append(row)
print(json.dumps(dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                      versions={t:run([t, '--version']) for t in ['clang', 'lld-link', 'llvm-dlltool']},
                      rows=rows), indent=2))
