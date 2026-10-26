#!/usr/bin/env python3
"""Compare standalone and embedded VERSION byte identities in complete ELF links."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def run(argv):
    p = subprocess.run(list(map(str, argv)), capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE="off"))
    return {'argv': list(map(str, argv)), 'status': p.returncode,
            'stdout': p.stdout.decode(errors='backslashreplace'),
            'stderr': p.stderr.decode(errors='backslashreplace')}


def exports(path):
    b = path.read_bytes()
    assert b[:6] == b'\x7fELF\x02\x01'
    off = struct.unpack_from('<Q', b, 40)[0]
    stride, count = struct.unpack_from('<HH', b, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', b, off + i * stride)
               for i in range(count)]
    result = []
    for h in headers:
        if h[1] != 11:
            continue
        strings = headers[h[6]]
        names = b[strings[4]:strings[4] + strings[5]]
        for pos in range(h[4], h[4] + h[5], h[9]):
            n, info, other, index, value, size = struct.unpack_from('<IBBHQQ', b, pos)
            if index and info >> 4 in (1, 2) and other & 3 == 0 and info & 15 == 2:
                result.append(names[n:].split(b'\0', 1)[0].hex())
    return sorted(result)


def native(path, name):
    lib = ctypes.CDLL(str(path))
    process = ctypes.CDLL(None)
    lookup = process.dlvsym
    lookup.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lookup.restype = ctypes.c_void_p
    address = lookup(lib._handle, name, b'V1')
    assert address, (path, name)
    value = ctypes.CFUNCTYPE(ctypes.c_int)(address)()
    assert value == 7, (path, value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    drivers = root / 'drivers'
    drivers.mkdir(exist_ok=True)
    for name in ('ld', 'ld.lld'):
        link = drivers / name
        link.unlink(missing_ok=True)
        link.symlink_to(binary)
    cases = {'ff-tail': b'probe_\xff', 'ff-head': b'\xff_probe',
             'c3-tail': b'probe_\xc3', 'c3-head': b'\xc3_probe',
             'ascii': b'probe_ascii', 'unicode': 'probe_é'.encode(),
             'replacement': 'probe_\ufffd'.encode(),
             'hash-comment': b'probe_ascii', 'block-comment': b'probe_ascii'}
    rows = []
    for case, name in cases.items():
        asm, obj = root / (case + '.s'), root / (case + '.o')
        asm.write_bytes(b'.text\n.byte 0x90\n.globl "' + name + b'"\n.type "' + name +
                        b'",@function\n"' + name + b'": mov $7,%eax; ret\n'
                        b'.globl decoy\n.type decoy,@function\ndecoy: mov $11,%eax; ret\n'
                        b'.section .note.GNU-stack,"",@progbits\n')
        assert run(['clang', '-c', asm, '-o', obj])['status'] == 0
        comment = (b'# ignored \xff\n' if case == 'hash-comment' else
                   b'/* ignored \xff */\n' if case == 'block-comment' else b'')
        body = comment + b'V1 { global: "' + name + b'"; local: *; };\n'
        standalone, inline, include = [root / (case + suffix) for suffix in
                                       ('.ver', '.ld', '-include.ld')]
        standalone.write_bytes(body)
        inline.write_bytes(b'VERSION {\n' + body + b'}\n')
        include.write_text('INCLUDE "' + str(inline) + '"\n')
        for route, flags in [('standalone', ['--version-script', standalone]),
                             ('explicit', ['-T', inline]), ('include', ['-T', include]),
                             ('positional', [inline])]:
            for frontend in ('gnu', 'lld'):
                reference = ['ld'] if frontend == 'gnu' else [args.lld, '-flavor', 'gnu']
                candidate = [drivers / ('ld' if frontend == 'gnu' else 'ld.lld')]
                row = {'case': case, 'name_hex': name.hex(), 'route': route,
                       'frontend': frontend, 'assembly_hex': asm.read_bytes().hex(),
                       'scripts_hex': {str(f): f.read_bytes().hex()
                                       for f in (standalone, inline, include)}}
                for label, tool in [('reference', reference), ('candidate', candidate)]:
                    output = root / f'{case}-{route}-{frontend}-{label}.so'
                    output.unlink(missing_ok=True)
                    record = run(tool + ['-shared'] + flags + [obj, '-o', output])
                    record['output_exists'] = output.exists()
                    if record['status'] == 0:
                        record['exports'] = exports(output)
                        assert name.hex() in record['exports'], record
                        assert b'decoy'.hex() not in record['exports'], record
                        record['native_dlvsym'] = native(output, name)
                    row[label] = record
                a, b = row['reference'], row['candidate']
                row['mismatch'] = ((a['status'] == 0) != (b['status'] == 0)
                                   or a.get('exports') != b.get('exports'))
                rows.append(row)
    metadata = {'source': run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(),
                'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'tools': {str(t): run(argv)['stdout'].splitlines()[0]
                          for t, argv in [('ld', ['ld', '--version']),
                                          (args.lld, [args.lld, '-flavor', 'gnu', '--version']),
                                          ('clang', ['clang', '--version'])]}, 'rows': rows}
    (root / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(json.dumps({'pairs': len(rows), 'mismatches': sum(r['mismatch'] for r in rows),
                      'native_calls': sum('native_dlvsym' in r[k] for r in rows
                                          for k in ('reference', 'candidate'))}, indent=2))


if __name__ == '__main__':
    main()
