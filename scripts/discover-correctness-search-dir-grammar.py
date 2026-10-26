#!/usr/bin/env python3
"""Compare SEARCH_DIR arity and comma-bearing directory identity end to end."""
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
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--build-source', required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    candidate = args.bald.resolve()
    rows = []
    entry = '.globl _start\n.text\n_start: call answer; mov %eax,%edi; mov $60,%eax; syscall\n'
    layout = 'SECTIONS { . = 0x400000; .text : { *(.text) } }'
    with tempfile.TemporaryDirectory(prefix='bald-search-dir-') as directory:
        w = Path(directory)
        for name in ['ld', 'ld.lld']:
            (w / name).symlink_to(candidate)
        (w / 'entry.s').write_text(entry)
        result = run(['clang', '-c', w / 'entry.s', '-o', w / 'entry.o'])
        assert result.returncode == 0, result.stderr
        for name, value in [('good', 11), ('good,dir', 7)]:
            d = w / name
            d.mkdir()
            assembly = f'.globl answer\n.text\nanswer: mov ${value},%eax; ret\n'
            (d / 'answer.s').write_text(assembly)
            result = run(['clang', '-c', d / 'answer.s', '-o', d / 'answer.o'])
            assert result.returncode == 0, result.stderr
            result = run(['ar', 'rcs', d / 'libchoice.a', d / 'answer.o'])
            assert result.returncode == 0, result.stderr
        good = w / 'good'
        comma = w / 'good,dir'
        cases = [
            ('empty', 'SEARCH_DIR()', True),
            ('two_names', f'SEARCH_DIR({good} {comma})', True),
            ('two_quoted', f'SEARCH_DIR("{good}" "{comma}")', True),
            ('comma_separator', f'SEARCH_DIR({good}, {comma})', True),
            ('comma_name', f'SEARCH_DIR({comma})', False),
            ('quoted_comma_name', f'SEARCH_DIR("{comma}")', False),
            ('one_name', f'SEARCH_DIR({good})', False),
            ('one_quoted', f'SEARCH_DIR("{good}")', False),
            ('repeated_directives', f'SEARCH_DIR("{comma}") SEARCH_DIR("{good}")', False),
        ]
        for mode in ['gnu', 'lld']:
            reference = Path('/usr/bin/ld') if mode == 'gnu' else args.lld.absolute()
            for route in ['direct', 'include']:
                for name, directive, fallback in cases:
                    (w / 'included.ld').write_text(directive)
                    prefix = directive if route == 'direct' else f'INCLUDE "{w / "included.ld"}"'
                    script = prefix + '\nINPUT(-lchoice)\n' + layout
                    (w / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'case': name,
                           'script': script, 'included_script': directive,
                           'fallback_search': fallback}
                    for label, linker in [('reference', reference),
                                          ('candidate', w / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = w / 'out'
                        out.unlink(missing_ok=True)
                        command = [linker, w / 'entry.o']
                        if fallback:
                            command += ['-L', comma]
                        command += ['-T', w / 'layout.ld', '-o', out]
                        result = run(command)
                        record = {'command': list(map(str, command)), 'returncode': result.returncode,
                                  'stderr': result.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if result.returncode == 0:
                            data = out.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01'
                            record['elf'] = {'type': struct.unpack_from('<H', data, 16)[0],
                                             'machine': struct.unpack_from('<H', data, 18)[0],
                                             'entry': struct.unpack_from('<Q', data, 24)[0]}
                            record['sha256'] = digest(out)
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] in [7, 11], record
                        else:
                            assert not out.exists(), record
                        row[label] = record
                    row['matches'] = all(row['reference'].get(k) == row['candidate'].get(k)
                                         for k in ['returncode', 'elf', 'native_exit'])
                    rows.append(row)
    references = [Path('/usr/bin/ld'), args.lld.absolute()]
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source, 'candidate_sha256': digest(candidate),
              'assembly': entry, 'archive_answers': {'good': 11, 'good,dir': 7},
              'references': {str(r): {'version': run([r, '--version']).stdout.decode().splitlines()[0],
                                     'sha256': digest(r)} for r in references},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
