#!/usr/bin/env python3
"""Retain full-link PHDR AT phase and EXTERN list grammar comparisons."""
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


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--build-source', required=True)
    ap.add_argument('--family', choices=['at', 'extern'], required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    candidate = args.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    cases = (['0x400000', '.', 'ADDR(.text)', 'SIZEOF(.text)', 'chosen',
              'missing', 'CONSTANT(MAXPAGESIZE)', '(1 ? 0x400000 : missing)',
              '(0 ? missing : 0x400000)', '(0x200000 + 0x200000)']
             if args.family == 'at' else
             ['EXTERN()', 'EXTERN(, _start)', 'EXTERN(_start,)',
              'EXTERN(_start,, _start)', 'EXTERN(,,)', 'EXTERN(_start)',
              'EXTERN(_start, _start)', 'EXTERN(_start _start)',
              '', 'ENTRY(_start)'])
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-phdr-extern-') as directory:
        work = Path(directory)
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode in refs:
            for route in ['direct', 'include']:
                for vma in ([0x400000, 0x600000] if args.family == 'at' else [0x400000]):
                    for case in cases:
                        directive = (f'PHDRS {{ text PT_LOAD FLAGS(5); meta PT_NULL AT({case}) FLAGS(4); }}'
                                     if args.family == 'at' else case)
                        layout = (f'SECTIONS {{ . = {vma}; .text : {{ *(.text) }} '
                                  + (':text :meta ' if args.family == 'at' else '')
                                  + f'chosen = {vma}; }}')
                        (work / 'included.ld').write_text(directive)
                        script = (directive if route == 'direct' else
                                  f'INCLUDE "{work / "included.ld"}"') + '\n' + layout
                        (work / 'layout.ld').write_text(script)
                        row = {'mode': mode, 'route': route, 'vma': vma, 'case': case,
                               'script': script, 'included_script': directive}
                        for name, tool in [('reference', refs[mode]),
                                           ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            out = work / name
                            out.unlink(missing_ok=True)
                            command = [tool, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                            result = run(command)
                            record = {'command': list(map(str, command)),
                                      'returncode': result.returncode,
                                      'stderr': result.stderr.decode(errors='replace'),
                                      'output_exists': out.exists()}
                            if result.returncode == 0:
                                data = out.read_bytes()
                                assert data[:6] == b'\x7fELF\x02\x01'
                                offset = struct.unpack_from('<Q', data, 32)[0]
                                size, count = struct.unpack_from('<HH', data, 54)
                                headers = [struct.unpack_from('<IIQQQQQQ', data, offset+i*size)
                                           for i in range(count)]
                                loads = [{'flags': h[1], 'vaddr': h[3], 'paddr': h[4],
                                          'filesz': h[5], 'memsz': h[6]} for h in headers if h[0] == 1]
                                record['entry'] = struct.unpack_from('<Q', data, 24)[0]
                                if args.family == 'at':
                                    record['loads'] = loads
                                    record['at_paddr'] = next(h[4] for h in headers if h[0] == 0)
                                    record['program_headers'] = headers
                                record['native_exit'] = run([out]).returncode
                                assert record['native_exit'] == 7, record
                            else:
                                assert not out.exists(), record
                            row[name] = record
                        keys = ['returncode', 'entry', 'loads', 'at_paddr', 'native_exit']
                        row['matches'] = all(row['reference'].get(k) == row['candidate'].get(k) for k in keys)
                        rows.append(row)
    report = {'family': args.family, 'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source, 'candidate_sha256': digest(candidate),
              'assembly': assembly, 'references': {mode: {'path': str(p), 'sha256': digest(p),
              'version': run([p, '--version']).stdout.decode().splitlines()[0]} for mode, p in refs.items()},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
