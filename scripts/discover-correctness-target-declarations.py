#!/usr/bin/env python3
"""Record bounded Script target declarations and file-group context acceptance matrices."""
import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile

from reference_lld import reference_lld


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, cwd):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                            timeout=30, env={**os.environ, 'BALD_CACHE': '0'})
    return {'command': list(map(str, command)), 'status': result.returncode,
            'stdout': result.stdout.decode(errors='backslashreplace'),
            'stderr': result.stderr.decode(errors='backslashreplace')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--family', required=True, choices=['format', 'arch', 'group'])
    parser.add_argument('--build-source', help='Revision used to build the supplied candidate')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    bald = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    names = (['elf64-x86-64', '"elf64-x86-64"', 'junk-elf64-x86-64',
              'elf64-x86-64-junk', '"junk-elf64-x86-64"', 'totally-unknown']
             if args.family == 'format' else
             ['i386:x86-64', '"i386:x86-64"', 'i386', 'aarch64', 'totally-unknown',
              'junk-x86-64', '"junk-x86-64"', 'elf64-x86-64'])
    if args.family == 'group':
        names = ['AS_NEEDED(extra.o)', 'AS_NEEDED()',
                 'INPUT(AS_NEEDED(extra.o))', 'GROUP(AS_NEEDED(extra.o))',
                 'INPUT(extra.o)', '']
    directive = 'OUTPUT_FORMAT' if args.family == 'format' else 'OUTPUT_ARCH'
    assembly = '.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
    layout = 'ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
    if args.family == 'group':
        layout = layout.replace('*(.text) } }', '*(.text) } . = ALIGN(0x1000); .data : { *(.data) } }')
    report = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              'family': args.family, 'candidate': str(bald), 'candidate_sha256': digest(bald),
              'assembly': assembly, 'layout': layout, 'tools': {}, 'cases': []}
    report['build_source'] = args.build_source or report['source']
    with tempfile.TemporaryDirectory(prefix='bald-target-declarations-') as tmp:
        work = Path(tmp)
        (work / 'entry.s').write_text(assembly)
        compiler = Path(shutil.which('clang')).resolve()
        report['compiler'] = {'path': str(compiler), 'sha256': digest(compiler),
                              'version': run([compiler, '--version'], work)}
        report['compile'] = run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
        assert report['compile']['status'] == 0, report['compile']
        (work / 'extra.s').write_text('.data\n.long 0x12345678\n')
        report['compile_extra'] = run(['clang', '-c', 'extra.s', '-o', 'extra.o'], work)
        assert report['compile_extra']['status'] == 0
        for personality, reference in references.items():
            driver = work / ('ld' if personality == 'gnu' else 'ld.lld')
            driver.symlink_to(bald)
            report['tools'][personality] = {'path': str(reference), 'sha256': digest(reference),
                                            'version': run([reference, '--version'], work)}
            for route in ['direct', 'include']:
                for name in names:
                    declaration = (name if args.family == 'group' else f'{directive}({name})') + '\n'
                    script = declaration + layout if route == 'direct' else 'INCLUDE decl.ld\n' + layout
                    (work / 'decl.ld').write_text(declaration)
                    (work / 'layout.ld').write_text(script)
                    row = {'personality': personality, 'route': route, 'name': name,
                           'script': script, 'include': declaration}
                    for label, executable in [('reference', reference), ('candidate', driver)]:
                        output = work / label
                        output.unlink(missing_ok=True)
                        options = ['--no-fork', '--threads=1'] if label == 'candidate' else []
                        result = run([executable, *options, '-T', 'layout.ld', 'entry.o', '-o', output], work)
                        result['output_exists'] = output.exists()
                        if result['status'] == 0:
                            assert output.exists(), result
                            data = output.read_bytes()
                            assert data[:6] == b'\x7fELF\x02\x01', result
                            result['elf_machine'] = int.from_bytes(data[18:20], 'little')
                            result['elf_entry'] = int.from_bytes(data[24:32], 'little')
                            assert result['elf_machine'] == 62 and result['elf_entry'] == 0x400000, result
                            result['sha256'] = digest(output)
                            result['execution'] = run([output], work)
                            assert result['execution']['status'] == 7, result
                        else:
                            assert not output.exists(), result
                        row[label] = result
                    row['acceptance_mismatch'] = (row['reference']['status'] == 0) != (row['candidate']['status'] == 0)
                    report['cases'].append(row)
    report['summary'] = {'pairs': len(report['cases']),
                         'mismatches': sum(r['acceptance_mismatch'] for r in report['cases']),
                         'native_executions': sum('execution' in r[k] for r in report['cases']
                                                  for k in ['reference', 'candidate'])}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report['summary']))


if __name__ == '__main__':
    main()
