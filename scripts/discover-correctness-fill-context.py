#!/usr/bin/env python3
"""Retain full-link F181 fill-context discovery evidence; does not repair code."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from reference_lld import reference_lld


def section(path, wanted):
    b = path.read_bytes()
    offset = struct.unpack_from('<Q', b, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', b, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', b, offset + i * stride)
               for i in range(count)]
    h = headers[names_index]
    names = b[h[4]:h[4] + h[5]]
    for h in headers:
        if names[h[0]:].split(b'\0', 1)[0] == wanted:
            return b[h[4]:h[4] + h[5]].hex()
    raise AssertionError(wanted)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--frontend', choices=['gnu', 'lld'], required=True)
    args = p.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    driver = root / ('ld' if args.frontend == 'gnu' else 'ld.lld')
    driver.symlink_to(binary)
    reference = Path('/usr/bin/ld') if args.frontend == 'gnu' else Path(reference_lld('ld.lld'))
    env = dict(os.environ, BALD_CACHE='0')

    def run(cmd, stem):
        r = subprocess.run(list(map(str, cmd)), capture_output=True, env=env, timeout=60)
        (root / (stem + '.log')).write_bytes(r.stdout + r.stderr)
        return r

    source = root / 'entry.s'
    source.write_text('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
    obj = root / 'entry.o'
    assert run(['clang', '-c', source, '-o', obj], 'assemble').returncode == 0
    expressions = ['0x1234', '(0x1234 + 0)', '0', '1',
                   'CONSTANT(MAXPAGESIZE)', 'CONSTANT(COMMONPAGESIZE)',
                   '(CONSTANT(MAXPAGESIZE) + 7)', 'SIZEOF(.text)',
                   'SIZEOF(.absent)', 'ALIGNOF(.text)', 'ALIGNOF(.absent)',
                   'ADDR(.text)', 'DEFINED(foo)', 'foo']
    if args.frontend == 'gnu':
        expressions += ['SIZEOF_HEADERS', 'SIZEOF_HEADERS + 7']
    cases = []
    for expr in expressions:
        for route in ['body', 'trailer']:
            ident = f'{len(cases):02d}'
            script = root / (ident + '.ld')
            body = f'FILL({expr});' if route == 'body' else ''
            trailer = f' = {expr}' if route == 'trailer' else ''
            data_address = 'ALIGN(0x1000)' if args.frontend == 'lld' else ''
            script.write_text('foo = 0x1234; SECTIONS { . = 0x400000; '
                              '.text : { *(.text) } ' + f'.data {data_address} : {{ '
                              f'{body} BYTE(0xaa); . += 8; BYTE(0xbb); }}{trailer} }}\n')
            row = dict(id=ident, expression=expr, route=route)
            for label, linker in [('reference', reference), ('candidate', driver)]:
                out = root / (ident + '-' + label + '.elf')
                cmd = [linker, '-T', script, obj, '-o', out]
                r = run(cmd, ident + '-' + label)
                value = dict(command=list(map(str, cmd)), returncode=r.returncode,
                             published=out.exists())
                if r.returncode == 0:
                    value['data'] = section(out, b'.data')
                    value['native_exit'] = run([out], ident + '-' + label + '-native').returncode
                    assert value['native_exit'] == 7
                else:
                    assert not out.exists()
                row[label] = value
            a, b = row['reference'], row['candidate']
            row['mismatch'] = ((a['returncode'] == 0) != (b['returncode'] == 0)
                               or a.get('data') != b.get('data'))
            cases.append(row)
    metadata = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                    candidate=str(binary), candidate_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    reference=str(reference), reference_sha256=hashlib.sha256(reference.read_bytes()).hexdigest(),
                    reference_version=subprocess.check_output([str(reference), '--version'], text=True).splitlines()[0],
                    frontend=args.frontend, profile='ci-test --no-default-features', cases=cases)
    (root / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(json.dumps(dict(cases=len(cases), mismatches=sum(c['mismatch'] for c in cases),
                         controls=sum(not c['mismatch'] for c in cases))))
    # Keep text fixtures/logs and decoded evidence; avoid committing executables.
    for path in [driver, obj, *root.glob('*.elf')]:
        path.unlink()


if __name__ == '__main__':
    main()
