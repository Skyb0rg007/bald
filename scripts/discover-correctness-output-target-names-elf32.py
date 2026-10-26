#!/usr/bin/env python3
"""Reference-compare script target names; retain acceptance and native consumers."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command, cwd=None):
    return subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                          timeout=120, env={**os.environ, 'BALD_CACHE': '0'})


def identity(path):
    return {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'version': run([path, '--version']).stdout.decode(errors='replace').splitlines()[0]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    rows = []
    assemblies = {
        64: '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n',
        32: '.globl _start\n.text\n_start: mov $7,%ebx; mov $1,%eax; int $0x80\n',
    }
    with tempfile.TemporaryDirectory(prefix='bald-output-target-names-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        for bits, assembly in assemblies.items():
            (work / f'entry{bits}.s').write_text(assembly)
            compiled = run(['as', f'--{bits}', f'entry{bits}.s', '-o', f'entry{bits}.o'], work)
            assert compiled.returncode == 0, compiled.stderr
        for bits in [64, 32]:
            arch = 'i386:x86-64' if bits == 64 else 'i386'
            fmt = 'elf64-x86-64' if bits == 64 else 'elf32-i386'
            directives = [
                ('control', ''),
                ('control', f'OUTPUT_FORMAT({fmt})'),
                ('control', f'OUTPUT_FORMAT("{fmt}")'),
                ('format-name', f'OUTPUT_FORMAT({fmt}-nonexistent)'),
                ('format-name', f'OUTPUT_FORMAT(nonexistent-{fmt})'),
                ('format-name', f'OUTPUT_FORMAT("{fmt}-nonexistent")'),
                ('control', 'OUTPUT_FORMAT(nonexistent)'),
                ('control', f'OUTPUT_ARCH({arch})'),
                ('control', f'OUTPUT_ARCH("{arch}")'),
                ('arch-name', f'OUTPUT_ARCH({arch}:nonexistent)'),
                ('arch-name', f'OUTPUT_ARCH(nonexistent-{arch})'),
                ('arch-name', 'OUTPUT_ARCH(nonexistent)'),
                ('arch-name', 'OUTPUT_ARCH(aarch64)'),
                ('arch-comment', f'OUTPUT_ARCH({arch} /* ignored ) */)'),
                ('arch-comment', f'OUTPUT_ARCH({arch} /* ignored */)'),
            ]
            for mode, reference in references.items():
                for route in ['direct', 'include']:
                    for family, directive in directives:
                        (work / 'included.ld').write_text(directive + '\n')
                        script = ((directive + '\n') if route == 'direct' else 'INCLUDE included.ld\n')
                        script += 'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
                        (work / 'layout.ld').write_text(script)
                        row = {'bits': bits, 'mode': mode, 'route': route,
                               'family': family, 'directive': directive,
                               'script': script, 'included_script': directive + '\n'}
                        for label, linker in [('reference', reference), ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            output = work / f'{label}.out'
                            output.unlink(missing_ok=True)
                            command = [str(linker), '-m', 'elf_x86_64' if bits == 64 else 'elf_i386',
                                       '-T', 'layout.ld', f'entry{bits}.o', '-o', output.name]
                            linked = run(command, work)
                            record = {'command': command, 'returncode': linked.returncode,
                                      'stdout': linked.stdout.decode(errors='replace'),
                                      'stderr': linked.stderr.decode(errors='replace'),
                                      'output_exists': output.exists()}
                            if linked.returncode == 0:
                                data = output.read_bytes()
                                assert data[:6] == b'\x7fELF' + bytes([2 if bits == 64 else 1, 1])
                                record['elf'] = {'type': struct.unpack_from('<H', data, 16)[0],
                                                 'machine': struct.unpack_from('<H', data, 18)[0],
                                                 'entry': struct.unpack_from('<Q' if bits == 64 else '<I', data, 24)[0]}
                                record['sha256'] = hashlib.sha256(data).hexdigest()
                                assert record['elf']['machine'] == (62 if bits == 64 else 3)
                                try:
                                    record['native_exit'] = run([output], work).returncode
                                    assert record['native_exit'] == 7, record
                                except OSError as error:
                                    if bits != 32 or error.errno != errno.ENOEXEC:
                                        raise
                                    record['native_unavailable'] = 'host rejects ELF32 execution (ENOEXEC)'
                            else:
                                assert not output.exists(), record
                            row[label] = record
                        row['matches'] = ((row['reference']['returncode'] == 0) ==
                                          (row['candidate']['returncode'] == 0) and
                                          all(row['reference'].get(key) == row['candidate'].get(key)
                                              for key in ['output_exists', 'elf', 'native_exit']))
                        rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source, 'candidate': identity(candidate),
              'references': {mode: identity(path) for mode, path in references.items()},
              'assembler': identity(Path('/usr/bin/as')), 'assemblies': assemblies,
              'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")
    for family in sorted({row['family'] for row in rows}):
        subset = [row for row in rows if row['family'] == family]
        print(f"{family}: {sum(not row['matches'] for row in subset)}/{len(subset)} mismatches")


if __name__ == '__main__':
    main()
