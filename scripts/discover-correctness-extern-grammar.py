#!/usr/bin/env python3
"""Compare GNU/LLD EXTERN list grammar, publication and archive extraction."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--build-source', required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    candidate = args.bald.resolve()
    entry = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    anchor = '.globl anchor\n.text\nanchor: ret\n'
    directives = ['EXTERN()', 'EXTERN(,)', 'EXTERN(,anchor)',
                  'EXTERN(anchor,)', 'EXTERN(anchor,,anchor)',
                  'EXTERN(anchor)', 'EXTERN("anchor")',
                  'EXTERN(anchor anchor)', 'EXTERN(anchor,anchor)', '']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-extern-grammar-') as directory:
        w = Path(directory)
        for name in ['ld', 'ld.lld']:
            (w / name).symlink_to(candidate)
        for name, assembly in [('entry', entry), ('anchor', anchor)]:
            (w / f'{name}.s').write_text(assembly)
            result = run(['clang', '-c', w / f'{name}.s', '-o', w / f'{name}.o'])
            assert result.returncode == 0, result.stderr
        result = run(['ar', 'rcs', w / 'libanchor.a', w / 'anchor.o'])
        assert result.returncode == 0, result.stderr
        for mode in ['gnu', 'lld']:
            reference = Path('/usr/bin/ld') if mode == 'gnu' else args.lld.absolute()
            for route in ['direct', 'include']:
                for directive in directives:
                    (w / 'included.ld').write_text(directive)
                    prefix = directive if route == 'direct' else f'INCLUDE "{w / "included.ld"}"'
                    script = prefix + '\nSECTIONS { . = 0x400000; .text : { *(.text) } }'
                    (w / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'directive': directive,
                           'script': script, 'included_script': directive}
                    for label, linker in [('reference', reference),
                                          ('candidate', w / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = w / 'out'
                        out.unlink(missing_ok=True)
                        command = [linker, w / 'entry.o', '-T', w / 'layout.ld',
                                   w / 'libanchor.a', '-o', out]
                        result = run(command)
                        record = {'command': list(map(str, command)), 'returncode': result.returncode,
                                  'stderr': result.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if result.returncode == 0:
                            assert out.read_bytes()[:6] == b'\x7fELF\x02\x01'
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] == 7, record
                            symbols = run(['nm', '--defined-only', out])
                            assert symbols.returncode == 0, symbols.stderr
                            record['symbols'] = symbols.stdout.decode()
                            record['anchor_extracted'] = any(line.split()[-1] == 'anchor'
                                for line in record['symbols'].splitlines() if line.split())
                            assert record['anchor_extracted'] == ('anchor' in directive), record
                            record['sha256'] = digest(out)
                        else:
                            assert not out.exists(), record
                        row[label] = record
                    row['matches'] = all(row['reference'].get(k) == row['candidate'].get(k)
                                         for k in ['returncode', 'native_exit', 'anchor_extracted'])
                    rows.append(row)
    references = [Path('/usr/bin/ld'), args.lld.absolute()]
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source, 'candidate_sha256': digest(candidate),
              'assembly': {'entry': entry, 'archive_member': anchor},
              'references': {str(r): {'version': run([r, '--version']).stdout.decode().splitlines()[0],
                                     'sha256': digest(r)} for r in references},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
