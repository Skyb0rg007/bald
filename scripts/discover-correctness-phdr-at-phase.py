#!/usr/bin/env python3
"""Compare PHDRS AT expression phases with independent ELF header decoding."""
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    expressions = ['0x400000', '0', '12', '64', '120', '.', 'ADDR(.text)',
                   'SIZEOF(.text)', 'foo', 'missing', 'ALIGN(0x1000)',
                   'SIZEOF_HEADERS', '1 ? 0x400000 : missing']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-phdr-at-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['cc', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode in ['gnu', 'lld']:
            for route in ['direct', 'include']:
                for expression in expressions:
                    content = (f'foo = 0x500000; PHDRS {{ t PT_LOAD AT({expression}) FLAGS(5); }} '
                               'SECTIONS { .text 0x400000 : { *(.text) } :t }')
                    (work / 'included.ld').write_text(content)
                    script = content if route == 'direct' else f'INCLUDE "{work / "included.ld"}"'
                    (work / 'layout.ld').write_text(script)
                    row = dict(mode=mode, route=route, expression=expression,
                               script=script, included_script=content)
                    reference = Path('/usr/bin/ld') if mode == 'gnu' else args.lld.absolute()
                    for name, linker in [('reference', reference),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = work / name
                        out.unlink(missing_ok=True)
                        command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                        linked = run(command)
                        record = dict(command=list(map(str, command)), returncode=linked.returncode,
                                      stderr=linked.stderr.decode(errors='replace'), output_exists=out.exists())
                        if linked.returncode == 0:
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            offset = struct.unpack_from('<Q', data, 32)[0]
                            count = struct.unpack_from('<H', data, 56)[0]
                            stride = struct.unpack_from('<H', data, 54)[0]
                            headers = [struct.unpack_from('<IIQQQQQQ', data, offset + i * stride)
                                       for i in range(count)]
                            record['load_headers'] = [list(h) for h in headers if h[0] == 1]
                            assert len(record['load_headers']) == 1
                            record['paddr'] = record['load_headers'][0][4]
                            record['native_exit'] = run([out]).returncode
                        else:
                            assert not out.exists()
                        row[name] = record
                    row['matches'] = (row['reference']['returncode'] == row['candidate']['returncode']
                                      and row['reference'].get('load_headers') == row['candidate'].get('load_headers')
                                      and row['reference'].get('native_exit') == row['candidate'].get('native_exit'))
                    rows.append(row)
    report = dict(source=run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                  assembly=assembly, candidate_sha256=hashlib.sha256(candidate.read_bytes()).hexdigest(),
                  references={str(p): dict(version=run([p, '--version']).stdout.decode().splitlines()[0],
                                          sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                              for p in [Path('/usr/bin/ld'), args.lld.absolute()]},
                  cases=len(rows), mismatches=sum(not r['matches'] for r in rows), rows=rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")
    for row in rows:
        if not row['matches']:
            print(row['mode'], row['route'], row['expression'],
                  [(row[n]['returncode'], row[n].get('paddr')) for n in ['reference', 'candidate']])


if __name__ == '__main__':
    main()
