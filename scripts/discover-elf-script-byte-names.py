#!/usr/bin/env python3
"""Bounded discovery matrix for F287 version and dynamic-list consumers (not a repair test).

Run after sourcing tooling/bald-env.sh, passing a source-built bald-elf and
an empty results directory. Requires clang, GNU ld and pinned reference LLD.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from reference_lld import reference_lld


def run(argv):
    p = subprocess.run(list(map(str, argv)), capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE='off', LC_ALL='C'))
    return {'argv': list(map(str, argv)), 'status': p.returncode,
            'stdout_hex': p.stdout.hex(), 'stderr_hex': p.stderr.hex()}


def decode(path):
    """Read raw dynamic symbol identities and relocation targets from ELF64."""
    b = path.read_bytes()
    assert b[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', b, 40)[0]
    size, count = struct.unpack_from('<HH', b, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', b, offset+i*size)
                for i in range(count)]
    symbols = {}
    exports = []
    for i, s in enumerate(sections):
        if s[1] != 11:
            continue
        strings = sections[s[6]]
        strings = b[strings[4]:strings[4]+strings[5]]
        names = []
        for at in range(s[4], s[4]+s[5], s[9]):
            name, info, other, shndx, value, length = struct.unpack_from('<IBBHQQ', b, at)
            name = strings[name:strings.index(0, name)]
            names.append(name)
            if shndx and info >> 4 in (1, 2) and info & 15 == 2:
                exports.append(name.hex())
        symbols[i] = names
    relocations = []
    for s in sections:
        if s[1] != 4 or s[6] not in symbols:
            continue
        for at in range(s[4], s[4]+s[5], s[9]):
            info = struct.unpack_from('<Q', b, at+8)[0]
            relocations.append(symbols[s[6]][info >> 32].hex())
    return {'exports_hex': sorted(exports), 'relocation_names_hex': sorted(relocations)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--family', choices=['version', 'dynamic'], required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    (root/'bald').symlink_to(binary)
    (root/'ld.lld').symlink_to(binary)
    records = []
    variants = [(f'raw-{raw.hex()}-{quote}', b'f'+raw, quote, b'', True)
                for raw in [b'\xff', b'\xc3'] for quote in [True]]
    variants += [('comment-'+raw.hex(), b'plain', True, b'# '+raw+b'\n', True)
                 for raw in [b'\xff', b'\xc3']]
    variants += [('ascii', b'plain', True, b'', False),
                 ('unicode', 'f\u00e9'.encode(), True, b'', False)]
    options = ['--version-script'] if args.family == 'version' else [
        '--dynamic-list', '--export-dynamic-symbol-list']
    for option in options:
        for label, name, quoted, comment, mismatch in variants:
            case = root/(option[2:]+'-'+label)
            case.mkdir()
            source = (b'.text\n.globl "'+name+b'"\n.type "'+name+b'",@function\n"'+name+
                      b'": mov $11,%eax\nret\n.globl caller\n.type caller,@function\ncaller: call "'+
                      name+b'"@PLT\nret\n.globl _start\n_start: ret\n')
            (case/'input.s').write_bytes(source)
            compile_result = run(['clang', '--target=x86_64-linux-gnu', '-c', case/'input.s', '-o', case/'input.o'])
            assert compile_result['status'] == 0, compile_result
            pattern = b'"'+name+b'"' if quoted else name
            script = (b'V1 { global: '+pattern+b'; local: *; };\n' if args.family == 'version'
                      else b'{ '+pattern+b'; };\n')
            (case/'list').write_bytes(comment+script)
            flags = ['-pie', '-e', '_start'] if option == '--export-dynamic-symbol-list' else ['-shared']
            flags += ['-z', 'noexecstack']
            if option == '--dynamic-list':
                flags += ['-Bsymbolic']
            for flavor, reference in [('bald', 'ld'), ('ld.lld', reference_lld('ld.lld'))]:
                pair = {'case': case.name, 'flavor': flavor, 'expected_mismatch': mismatch,
                        'name_hex': name.hex(), 'script_hex': (comment+script).hex()}
                for who, tool in [('reference', reference), ('candidate', root/flavor)]:
                    out = case/(flavor+'-'+who)
                    command = [tool]
                    if who == 'candidate':
                        command += ['--no-fork', '--threads=1']
                    result = run(command+flags+[str(case/'input.o'), option+'='+str(case/'list'), '-o', str(out)])
                    result['output_exists'] = out.exists()
                    if result['status'] == 0:
                        result['decoded'] = decode(out)
                        observed = result['decoded']['relocation_names_hex' if option == '--dynamic-list' else 'exports_hex']
                        assert name.hex() in observed, result
                        if args.family == 'version':
                            lib = ctypes.CDLL(str(out))
                            fn = ctypes.CFUNCTYPE(ctypes.c_int)((name, lib))
                            result['native_return'] = fn()
                            assert result['native_return'] == 11
                    pair[who] = result
                assert pair['reference']['status'] == 0, pair
                if mismatch:
                    assert pair['candidate']['status'] != 0, pair
                    assert not pair['candidate']['output_exists'], pair
                    assert b'utf-8' in bytes.fromhex(pair['candidate']['stderr_hex']).lower(), pair
                else:
                    assert pair['candidate']['status'] == 0, pair
                    assert pair['candidate']['decoded'] == pair['reference']['decoded'], pair
                records.append(pair)
    report = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD']).decode().strip(),
              'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'versions': {tool: run([tool, '--version']) for tool in ['clang', 'ld', reference_lld('ld.lld')]},
              'mismatches': sum(r['expected_mismatch'] for r in records),
              'controls': sum(not r['expected_mismatch'] for r in records), 'records': records}
    (root/'results.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f"{args.family}: {report['mismatches']} mismatches, {report['controls']} controls")


if __name__ == '__main__':
    main()
