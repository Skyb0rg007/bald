#!/usr/bin/env python3
"""Retain complete-link ASCIZ byte/NUL comparisons, without fixing the defects."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def sections(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    off = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * size)
               for i in range(count)]
    strings = headers[names]
    names = data[strings[4]:strings[4] + strings[5]]
    result = {}
    for header in headers:
        name = names[header[0]:].split(b'\0', 1)[0].decode()
        if name == '.data':
            result[name] = {'address': header[3], 'size': header[5],
                            'hex': data[header[4]:header[4] + header[5]].hex()}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    cases = [('raw_ff', b'x\xffy', b'x\xffy\0', 'raw'),
             ('raw_c3', b'x\xc3y', b'x\xc3y\0', 'raw'),
             ('nul_middle', b'x\0y', b'x\0', 'nul'),
             ('nul_first', b'\0xy', b'\0', 'nul'),
             ('nul_last', b'xy\0', b'xy\0', 'nul'),
             ('nul_twice', b'x\0y\0z', b'x\0', 'nul'),
             ('ascii', b'xy', b'xy\0', 'control'),
             ('unicode', 'xéy'.encode(), 'xéy\0'.encode(), 'control'),
             ('replacement', 'x�y'.encode(), 'x�y\0'.encode(), 'control'),
             ('empty', b'', b'\0', 'control'),
             ('escaped_zero', b'x\\000y', b'x\0y\0', 'control'),
             ('escaped_ff', b'x\\377y', b'x\xffy\0', 'control')]
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-asciz-bytes-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(args.bald.resolve())
        for mode in ['gnu', 'lld']:
            for route in ['direct', 'include']:
                for label, payload, expected, category in cases:
                    emitted = expected if mode == 'gnu' else b''
                    assembly = ('.globl _start\n.text\n_start:\n'
                                f'cmpb $0xa5, blob+{1 + len(emitted)}(%rip)\n'
                                'jne fail\nmov $7,%edi\njmp done\n'
                                'fail: mov $11,%edi\ndone: mov $60,%eax\nsyscall\n')
                    (work / 'e.s').write_text(assembly)
                    compiled = run(['as', work / 'e.s', '-o', work / 'e.o'])
                    assert compiled.returncode == 0, compiled.stderr
                    body = b'blob = .; BYTE(0x5a); ASCIZ "' + payload + b'" tail = .; BYTE(0xa5);'
                    (work / 'body.ld').write_bytes(body)
                    script = (b'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } . = 0x401000; .data : { '
                              + (body if route == 'direct' else
                                 b'INCLUDE "' + os.fsencode(work / 'body.ld') + b'"')
                              + b' } }')
                    (work / 's.ld').write_bytes(script)
                    row = {'mode': mode, 'route': route, 'case': label,
                           'category': category, 'payload_hex': payload.hex(),
                           'script_hex': script.hex(), 'body_hex': body.hex(),
                           'assembly': assembly, 'expected_data_hex': (b'\x5a' + emitted + b'\xa5').hex()}
                    reference = Path('/usr/bin/ld')
                    # Keep the ld.lld basename: rust-lld chooses its personality from argv[0].
                    if mode == 'lld':
                        reference = args.lld.absolute()
                    for name, linker in [('reference', reference),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        output = work / 'image'
                        output.unlink(missing_ok=True)
                        command = [linker, '-T', work / 's.ld', work / 'e.o', '-o', output]
                        linked = run(command)
                        record = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': output.exists()}
                        if linked.returncode == 0:
                            data = output.read_bytes()
                            record['sha256'] = hashlib.sha256(data).hexdigest()
                            record['sections'] = sections(data)
                            record['native_exit'] = run([output]).returncode
                            if name == 'reference':
                                assert record['sections']['.data']['hex'] == row['expected_data_hex'], row
                                assert record['native_exit'] == 7, row
                        row[name] = record
                    row['mismatch'] = (row['reference']['returncode'] != row['candidate']['returncode']
                                       or row['reference'].get('sections') != row['candidate'].get('sections'))
                    rows.append(row)
    tools = {}
    for name, path in [('bald', args.bald), ('lld', args.lld), ('gnu', Path('/usr/bin/ld'))]:
        tools[name] = {'path': str(path.absolute()), 'version': run([path, '--version']).stdout.decode(errors='replace'),
                       'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    exits = [r[name].get('native_exit') for r in rows for name in ['reference', 'candidate']
             if 'native_exit' in r[name]]
    result = {'build_source': args.build_source, 'tools': tools, 'rows': rows,
              'summary': {'pairs': len(rows), 'mismatches': sum(r['mismatch'] for r in rows),
                          'controls': sum(not r['mismatch'] for r in rows),
                          'native_exits': {str(code): exits.count(code) for code in sorted(set(exits))}}}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['summary']))


if __name__ == '__main__':
    main()
