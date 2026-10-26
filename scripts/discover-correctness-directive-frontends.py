#!/usr/bin/env python3
"""Compare frontend-specific top-level script directive acceptance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    rows = []
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    directives = ['OVERWRITE_SECTIONS { .extra : { BYTE(1) } }',
                  'LD_FEATURE("SANE_EXPR")', 'FORCE_COMMON_ALLOCATION',
                  'FORCE_GROUP_ALLOCATION', '', 'ENTRY(_start)']
    with tempfile.TemporaryDirectory(prefix='bald-directive-frontends-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode in ['gnu', 'lld']:
            for route in ['direct', 'include']:
                for directive in directives:
                    layout = 'SECTIONS { . = 0x400000; .text : { *(.text) } }'
                    (work / 'included.ld').write_text(directive)
                    script = (directive if route == 'direct' else
                              f'INCLUDE "{work / "included.ld"}"') + '\n' + layout
                    (work / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'directive': directive,
                           'script': script, 'included_script': directive}
                    reference = Path('/usr/bin/ld') if mode == 'gnu' else args.lld.absolute()
                    for name, linker in [('reference', reference),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = work / name
                        out.unlink(missing_ok=True)
                        command = [str(linker), '-T', str(work / 'layout.ld'),
                                   str(work / 'entry.o'), '-o', str(out)]
                        linked = run(command)
                        record = {'command': command, 'returncode': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if linked.returncode == 0:
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            record['elf'] = {'type': struct.unpack_from('<H', data, 16)[0],
                                             'machine': struct.unpack_from('<H', data, 18)[0],
                                             'entry': struct.unpack_from('<Q', data, 24)[0]}
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] == 7
                        else:
                            assert not out.exists()
                        row[name] = record
                    row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                         for key in ['returncode', 'elf', 'native_exit'])
                    rows.append(row)
    references = [Path('/usr/bin/ld'), args.lld.absolute()]
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source,
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'assembly': assembly,
              'references': {str(p): {'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                    'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in references},
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
