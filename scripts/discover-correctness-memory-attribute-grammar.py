#!/usr/bin/env python3
"""Compare frontend MEMORY attribute token grammar and empty negation lists."""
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
    attributes = ['', '!', '!!', 'r', 'rw', 'r!w', 'r w', 'r\tw', 'r\nw',
                  'R W', 'r ! w', 'r/**/w', 'r/*x*/w', 'r,w', 'z']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-memory-attributes-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['cc', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode in ['gnu', 'lld']:
            for route in ['direct', 'include']:
                for attribute in attributes:
                    content = (f'MEMORY {{ ram ({attribute}) : ORIGIN = 0x400000, LENGTH = 0x10000 }} '
                               'SECTIONS { .text : { *(.text) } >ram }')
                    (work / 'included.ld').write_text(content)
                    script = content if route == 'direct' else f'INCLUDE "{work / "included.ld"}"'
                    (work / 'layout.ld').write_text(script)
                    row = dict(mode=mode, route=route, attribute=attribute,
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
                            record['entry'] = struct.unpack_from('<Q', data, 24)[0]
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] == 7
                        else:
                            assert not out.exists()
                        row[name] = record
                    row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                         for key in ['returncode', 'entry', 'native_exit'])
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
            print(row['mode'], row['route'], repr(row['attribute']),
                  [row[n]['returncode'] for n in ['reference', 'candidate']])


if __name__ == '__main__':
    main()
