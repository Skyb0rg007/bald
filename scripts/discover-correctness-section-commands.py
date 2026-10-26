#!/usr/bin/env python3
"""Record complete-link section-command personality differences; no shipping claims."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


def run(argv):
    p = subprocess.run(list(map(str, argv)), capture_output=True, timeout=60)
    return {'argv': list(map(str, argv)), 'status': p.returncode,
            'stdout': p.stdout.decode(errors='backslashreplace'),
            'stderr': p.stderr.decode(errors='backslashreplace')}


def decode(path):
    b = path.read_bytes()
    is64 = b[4] == 2
    offset = struct.unpack_from('<Q' if is64 else '<I', b, 40 if is64 else 32)[0]
    stride, count, names = struct.unpack_from('<HHH', b, 58 if is64 else 46)
    fmt = '<IIQQQQIIQQ' if is64 else '<IIIIIIIIII'
    headers = [struct.unpack_from(fmt, b, offset + i * stride) for i in range(count)]
    h = headers[names]
    strings = b[h[4]:h[4] + h[5]]
    result = {}
    for h in headers:
        name = strings[h[0]:].split(b'\0', 1)[0]
        if name == b'.result':
            result['bytes'] = b[h[4]:h[4] + h[5]].hex()
        if h[1] != 2:
            continue
        sh = headers[h[6]]
        st = b[sh[4]:sh[4] + sh[5]]
        for pos in range(h[4], h[4] + h[5], h[9]):
            if is64:
                n, info, other, index, value, size = struct.unpack_from('<IBBHQQ', b, pos)
            else:
                n, value, size, info, other, index = struct.unpack_from('<IIIBBH', b, pos)
            name = st[n:].split(b'\0', 1)[0]
            if name in (b'begin', b'tail'):
                result[name.decode()] = value
    result['span'] = result['tail'] - result['begin']
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--family', choices=('squad', 'fill'), default='squad')
    p.add_argument('--source', help='commit used to build the supplied binary')
    args = p.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    drivers = root / 'drivers'
    drivers.mkdir(exist_ok=True)
    for name in ('ld', 'ld.lld'):
        link = drivers / name
        link.unlink(missing_ok=True)
        link.symlink_to(binary)
    rows = []
    cases = {
        'squad-zero': 'SQUAD(0)', 'squad-positive': 'SQUAD(7)',
        'squad-negative': 'SQUAD(-1)', 'squad-wide': 'SQUAD(0x123456789abcdef0)',
        'squad-symbol': 'SQUAD(_start)', 'squad-repeat': 'SQUAD(1) SQUAD(2)',
        'squad-undefined': 'SQUAD(missing)', 'squad-divzero': 'SQUAD(1 / 0)',
        'quad-control': 'QUAD(7)', 'long-control': 'LONG(7)',
        'byte-control': 'BYTE(7)', 'empty-control': '',
    }
    if args.family == 'fill':
        cases = {name: 'FILL(0x1234) . += 4; ' + command + ' . += 4;'
                 for name, command in {
                     'constructors': 'CONSTRUCTORS',
                     'sorted-constructors': 'SORT(CONSTRUCTORS)',
                     'named-constructors': 'SORT_BY_NAME(CONSTRUCTORS)',
                     'create-symbols': 'CREATE_OBJECT_SYMBOLS',
                     'absent-control': '',
                     'refill-control': 'CONSTRUCTORS FILL(0x1234)',
                 }.items()}
        cases['no-fill-control'] = '. += 4; CONSTRUCTORS . += 4;'
    for bits in (32, 64):
        obj = root / f'input-{bits}.o'
        asm = root / f'input-{bits}.s'
        code = ('mov $1,%eax; mov $tail,%ebx; sub $begin,%ebx; int $0x80'
                if bits == 32 else
                'mov $60,%eax; mov $tail,%edi; sub $begin,%edi; syscall')
        asm.write_text('.global _start\n.text\n_start: ' + code + '\n')
        compiled = run(['clang', f'-m{bits}', '-c', asm, '-o', obj])
        assert compiled['status'] == 0, compiled
        for name, command in cases.items():
            script = root / f'{bits}-{name}.ld'
            script.write_text('PHDRS { all PT_LOAD FLAGS(7); } SECTIONS { . = 0x400000; .text : { *(.text) } :all '
                              '.result : { BYTE(17) begin = .; ' + command +
                              ' tail = .; BYTE(34) } :all }\n')
            for personality in ('gnu', 'lld'):
                driver = 'ld' if personality == 'gnu' else 'ld.lld'
                row = {'bits': bits, 'case': name, 'personality': personality}
                for label, tool in [('reference', driver), ('candidate', drivers / driver)]:
                    output = root / f'{bits}-{name}-{personality}-{label}'
                    output.unlink(missing_ok=True)
                    record = run([tool, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64',
                                  '-T', script, obj, '-o', output])
                    record['output_exists'] = output.exists()
                    if record['status'] == 0:
                        record['elf'] = decode(output)
                        try:
                            record['native'] = run([output])['status']
                        except OSError as error:
                            record['native_unavailable'] = str(error)
                        else:
                            assert record['native'] == record['elf']['span'], record
                    row[label] = record
                ref, cand = row['reference'], row['candidate']
                row['mismatch'] = ((ref['status'] == 0) != (cand['status'] == 0) or
                                   ref.get('elf') != cand.get('elf'))
                rows.append(row)
    metadata = {'source': args.source or run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(),
                'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'tools': {t: run([t, '--version'])['stdout'].splitlines()[0]
                          for t in ('ld', 'ld.lld', 'clang')},
                'rows': rows}
    (root / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    bad = [r for r in rows if r['mismatch']]
    print(json.dumps({'comparisons': len(rows), 'mismatches': len(bad),
                      'cases': [[r['bits'], r['personality'], r['case']] for r in bad]}, indent=2))


if __name__ == '__main__':
    main()
