#!/usr/bin/env python3
"""Compare section-header and SEARCH_DIR grammar against GNU and pinned LLD."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


def run(command, cwd):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                            env={**os.environ, 'BALD_CACHE': '0'}, timeout=60)
    return {'command': list(map(str, command)), 'status': result.returncode,
            'stdout': result.stdout.decode(errors='replace'),
            'stderr': result.stderr.decode(errors='replace')}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--family', choices=['section', 'search'], required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--build-source', required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    if args.family == 'section':
        cases = [('none', ''), ('align', 'ALIGN(32)'),
                 ('subalign', 'SUBALIGN(16)'), ('at', 'AT(0x400000)'),
                 ('align-subalign', 'ALIGN(32) SUBALIGN(16)'),
                 ('at-align', 'AT(0x400000) ALIGN(32)'),
                 ('repeat-align', 'ALIGN(16) ALIGN(32)'),
                 ('repeat-subalign', 'SUBALIGN(16) SUBALIGN(32)'),
                 ('repeat-at', 'AT(0x400000) AT(0x500000)'),
                 ('repeat-same-align', 'ALIGN(32) ALIGN(32)'),
                 ('repeat-same-at', 'AT(0x400000) AT(0x400000)')]
    else:
        cases = [('absent', ''), ('single', 'SEARCH_DIR(lib)'),
                 ('quoted-single', 'SEARCH_DIR("lib")'),
                 ('space-single', 'SEARCH_DIR("lib space")'),
                 ('repeated', 'SEARCH_DIR(lib) SEARCH_DIR("lib space")'),
                 ('empty', 'SEARCH_DIR()'), ('comma-only', 'SEARCH_DIR(,)'),
                 ('two-space', 'SEARCH_DIR(lib other)'),
                 ('two-comma', 'SEARCH_DIR(lib , other)'),
                 ('leading-comma', 'SEARCH_DIR(, lib)'),
                 ('trailing-comma', 'SEARCH_DIR(lib ,)')]
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-section-search-') as temporary:
        work = Path(temporary)
        for flavor in ['ld', 'ld.lld']:
            (work / flavor).symlink_to(candidate)
        assembly = '.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
        (work / 'entry.s').write_text(assembly)
        compile_result = run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
        assert compile_result['status'] == 0, compile_result
        for frontend, reference in references.items():
            for route in ['direct', 'include']:
                for name, fragment in cases:
                    layout = 'SECTIONS { . = 0x400000; .text : %s { *(.text) } }'
                    script = (layout % fragment if args.family == 'section'
                              else fragment + '\n' + layout % '')
                    (work / 'inner.ld').write_text(script)
                    (work / 'main.ld').write_text(script if route == 'direct'
                                                  else 'INCLUDE inner.ld\n')
                    row = {'frontend': frontend, 'route': route, 'case': name,
                           'script': script, 'runs': {}}
                    for label, tool in [('reference', reference),
                                        ('candidate', work / ('ld' if frontend == 'gnu' else 'ld.lld'))]:
                        output = work / 'image'
                        output.unlink(missing_ok=True)
                        result = run([tool, '-T', 'main.ld', 'entry.o', '-o', 'image'], work)
                        result['published'] = output.exists()
                        if result['status'] == 0:
                            data = output.read_bytes()
                            result['elf'] = {'type': struct.unpack_from('<H', data, 16)[0],
                                             'machine': struct.unpack_from('<H', data, 18)[0],
                                             'entry': struct.unpack_from('<Q', data, 24)[0]}
                            result['sha256'] = digest(output)
                            result['execution'] = run([output], work)
                            assert result['execution']['status'] == 7, result
                        else:
                            assert not result['published'], result
                        row['runs'][label] = result
                    row['acceptance_mismatch'] = ((row['runs']['reference']['status'] == 0)
                                                  != (row['runs']['candidate']['status'] == 0))
                    rows.append(row)
        record = {'source': run(['git', 'rev-parse', 'HEAD'], Path.cwd())['stdout'].strip(),
                  'build_source': args.build_source,
                  'build': 'cargo build -q -p bald --profile ci-test --no-default-features',
                  'assembly': assembly, 'compile': compile_result,
                  'tools': {name: {'path': str(path), 'sha256': digest(path),
                                   'version': run([path, '--version'], work)}
                            for name, path in {'bald': candidate, **references}.items()},
                  'pairs': len(rows),
                  'mismatches': sum(row['acceptance_mismatch'] for row in rows),
                  'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({key: record[key] for key in ['source', 'pairs', 'mismatches']}))


if __name__ == '__main__':
    main()
