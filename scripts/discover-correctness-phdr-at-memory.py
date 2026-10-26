#!/usr/bin/env python3
"""Record PHDR AT evaluation and MEMORY lookup comparisons, without repairing them."""
import argparse
import hashlib
import json
import os
import resource
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


def run(command):
    command = list(map(str, command))
    result = subprocess.run(command, capture_output=True, timeout=60,
                            env={**os.environ, 'BALD_CACHE': '0'})
    return {'command': command, 'status': result.returncode,
            'stdout': result.stdout.decode(errors='replace'),
            'stderr': result.stderr.decode(errors='replace')}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def headers(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 32)[0]
    stride, count = struct.unpack_from('<HH', data, 54)
    return [dict(zip(('type', 'flags', 'offset', 'vaddr', 'paddr', 'filesz', 'memsz', 'align'),
                     struct.unpack_from('<IIQQQQQQ', data, offset + stride * i)))
            for i in range(count)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--family', choices=['phase', 'memory'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    candidate = args.bald.resolve()
    references = {'ld': Path('/usr/bin/ld'), 'ld.lld': Path(reference_lld('ld.lld'))}
    if args.family == 'phase':
        references = {'ld.lld': references['ld.lld']}
    assembly = ('.global _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
                '.section .note.GNU-stack,"",@progbits\n')
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-phdr-at-memory-') as directory:
        work = Path(directory)
        for flavor in references:
            (work / flavor).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled['status'] == 0, compiled
        if args.family == 'phase':
            cases = [('AT', e) for e in ['0x800000 + .', '0x800000 + ADDR(.text)',
                     '0x800000 + LOADADDR(.text)', '0x800000 + SIZEOF_HEADERS',
                     '0x800000 + SIZEOF(.text)', '0x800000 + missing', 'chosen',
                     '0 ? missing : 0x800000', '0xc00000', '0x800000', '(0x800000 + 16)']]
        else:
            cases = [('AT', e) for e in ['ORIGIN(FLASH)', '0x800000 + LENGTH(FLASH)',
                     'ORIGIN(alias)', '0x800000 + LENGTH(alias)', '0x800000', '0x810000',
                     '0 ? ORIGIN(FLASH) : 0x800000']]
            cases += [('FLAGS', e) for e in ['ORIGIN(FLASH) == 0x800000 ? 5 : 6',
                      'LENGTH(FLASH) == 0x10000 ? 5 : 6',
                      'ORIGIN(alias) == 0x800000 ? 5 : 6',
                      'LENGTH(alias) == 0x10000 ? 5 : 6', '5',
                      '0 ? ORIGIN(FLASH) : 5']]
        for flavor, reference in references.items():
            for include in [False, True]:
                for consumer, expression in cases:
                    prefix = 'chosen = 0x800000;\n'
                    if args.family == 'memory':
                        prefix += ('MEMORY { ROM : ORIGIN = 0x400000, LENGTH = 0x10000\n'
                                   ' FLASH : ORIGIN = 0x800000, LENGTH = 0x10000 }\n'
                                   'REGION_ALIAS("alias", FLASH)\n')
                    directive = (prefix + f'PHDRS {{ text PT_LOAD {consumer}({expression}) '
                                 + ('FLAGS(5)' if consumer == 'AT' else '') + '; }\n')
                    layout = ('SECTIONS { .text 0x400000 : { *(.text) } '
                              + ('>ROM ' if args.family == 'memory' else '') + ':text }\n')
                    (work / 'directive.ld').write_text(directive)
                    script = (f'INCLUDE "{work / "directive.ld"}"\n' if include else directive) + layout
                    (work / 'layout.ld').write_text(script)
                    row = {'flavor': flavor, 'include': include, 'consumer': consumer,
                           'expression': expression, 'script': script, 'directive': directive}
                    for name, tool in [('reference', reference), ('candidate', work / flavor)]:
                        image = work / name
                        image.unlink(missing_ok=True)
                        result = run([tool, '-T', work / 'layout.ld', work / 'entry.o', '-o', image])
                        result['published'] = image.exists()
                        if result['status'] == 0:
                            result['headers'] = headers(image)
                            result['loads'] = [h for h in result['headers'] if h['type'] == 1]
                            assert len(result['loads']) == 1, result
                            result['native'] = run([image])
                            assert result['native']['status'] == 7, result
                        else:
                            assert not image.exists(), result
                        row[name] = result
                    row['acceptance_matches'] = ((row['reference']['status'] == 0)
                                                 == (row['candidate']['status'] == 0))
                    # Compare the consumer's exact semantic field, not incidental ELF layout.
                    field = 'paddr' if consumer == 'AT' else 'flags'
                    row['matches'] = row['acceptance_matches'] and (
                        row['reference']['status'] != 0 or
                        row['reference']['loads'][0][field] == row['candidate']['loads'][0][field])
                    rows.append(row)
    report = {'family': args.family, 'build_source': args.build_source,
              'recording_source': run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(),
              'candidate_sha256': digest(candidate), 'assembly': assembly, 'compile': compiled,
              'references': {str(p): {'sha256': digest(p), 'version': run([p, '--version'])}
                             for p in references.values()},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows),
              'acceptance_mismatches': sum(not r['acceptance_matches'] for r in rows),
              'native_executions': sum('native' in r[n] for r in rows
                                       for n in ['reference', 'candidate']), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print({k: report[k] for k in ['family', 'cases', 'mismatches',
                                 'acceptance_mismatches', 'native_executions']})


if __name__ == '__main__':
    main()
