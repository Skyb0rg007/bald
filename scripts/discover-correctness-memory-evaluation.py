#!/usr/bin/env python3
"""Complete ELF links probing MEMORY definition and declaration timing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv):
    p = subprocess.run(list(map(str, argv)), capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE='0'))
    return {'argv': list(map(str, argv)), 'rc': p.returncode,
            'stdout': p.stdout.decode(errors='replace'), 'stderr': p.stderr.decode(errors='replace')}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def chosen(path):
    b = path.read_bytes()
    off = struct.unpack_from('<Q', b, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', b, 58)
    hs = [struct.unpack_from('<IIQQQQIIQQ', b, off + i * stride) for i in range(count)]
    h = hs[names_index]
    section_names = b[h[4]:h[4] + h[5]]
    for h in hs:
        if h[1] != 2:
            continue
        n = hs[h[6]]
        names = b[n[4]:n[4] + n[5]]
        for pos in range(h[4], h[4] + h[5], h[9]):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', b, pos)
            if names[name:].split(b'\0', 1)[0] == b'chosen':
                section = 'ABS' if index == 0xfff1 else section_names[hs[index][0]:].split(b'\0', 1)[0].decode()
                return {'value': value, 'section': section}
    raise AssertionError('missing chosen')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--family', choices=['defined', 'fields'], required=True)
    args = p.parse_args()
    bald = args.bald.resolve()
    lld = Path(os.environ['RUSTUP_HOME']) / 'toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    report = {'source_commit': run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(),
              'bald_sha256': digest(bald), 'lld_sha256': digest(lld),
              'reproducer_sha256': digest(Path(__file__)), 'family': args.family,
              'versions': [run([lld, '-flavor', 'gnu', '--version']), run(['/usr/bin/ld', '--version'])],
              'cases': []}
    with tempfile.TemporaryDirectory(prefix='bald-memory-discovery-') as directory:
        root = Path(directory)
        for name in ['ld.bfd', 'ld.lld']:
            (root / name).symlink_to(bald)
        source = '.global _start\n.text\n_start: lea _start(%rip),%rdi; shr $22,%rdi; mov $60,%eax; syscall\n'
        (root / 'in.s').write_text(source)
        report['assembly'] = source
        report['assemble'] = run(['as', root / 'in.s', '-o', root / 'in.o'])
        assert report['assemble']['rc'] == 0
        cases = []
        if args.family == 'defined':
            for position in ['before', 'after']:
                for definition in ['7', 'ADDR(.text)', '.', 'SIZEOF(.text)']:
                    cases.append((position, definition, 'DEFINED(foo) ? 0x400000 : 0x800000'))
            cases += [('none', None, 'DEFINED(foo) ? 0x400000 : 0x800000'),
                      ('none', None, '0x400000'), ('none', None, '0x800000')]
        else:
            for length in [0x1000, 0x2000]:
                for origin in ['LENGTH(R) == 0xffffffffffffffff ? 0x400000 : 0x800000',
                               'LENGTH(R) == 0x1000 ? 0x400000 : 0x800000',
                               '0x400000', 'LENGTH(previous)', 'LENGTH(later) == 0xffffffffffffffff ? 0x400000 : 0x800000']:
                    cases.append(('fields', length, origin))
        for dialect in ['gnu', 'lld']:
            for position, definition, expression in cases:
                length = definition if args.family == 'fields' else 0x1000
                regions = f'R : ORIGIN = {expression}, LENGTH = {length}'
                if args.family == 'fields':
                    regions = 'previous : ORIGIN = 0, LENGTH = 0x400000 ' + regions + ' later : ORIGIN = 0, LENGTH = 0x1000'
                text = f'MEMORY {{ {regions} }} SECTIONS {{ .text : {{ chosen = .; *(.text) }} > R }}'
                if position == 'before':
                    text = f'foo = {definition}; ' + text
                elif position == 'after':
                    text += f' foo = {definition};'
                (root / 'in.ld').write_text(text + '\n')
                record = {'dialect': dialect, 'position': position, 'definition': definition,
                          'expression': expression, 'script': text}
                for who, command in [('reference', ['/usr/bin/ld'] if dialect == 'gnu' else [lld, '-flavor', 'gnu']),
                                     ('bald', [root / ('ld.bfd' if dialect == 'gnu' else 'ld.lld')])]:
                    artifact = root / who
                    artifact.unlink(missing_ok=True)
                    result = run(command + ['-T', root / 'in.ld', root / 'in.o', '-o', artifact])
                    result['output_exists'] = artifact.exists()
                    if result['rc'] == 0:
                        result['symbol'] = chosen(artifact)
                        result['sha256'] = digest(artifact)
                        result['runtime'] = run([artifact])
                        assert result['runtime']['rc'] in [1, 2], result
                    else:
                        assert not artifact.exists(), result
                    record[who] = result
                a, b = record['reference'], record['bald']
                record['agrees'] = (a['rc'] == 0, a.get('symbol'), a.get('runtime', {}).get('rc')) == (b['rc'] == 0, b.get('symbol'), b.get('runtime', {}).get('rc'))
                report['cases'].append(record)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': len(report['cases']), 'mismatches': sum(not c['agrees'] for c in report['cases'])}))


if __name__ == '__main__':
    main()
