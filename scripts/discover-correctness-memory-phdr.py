#!/usr/bin/env python3
"""Record complete-link MEMORY grammar and PHDR FLAGS reference comparisons."""
import argparse
import hashlib
import json
import os
import resource
from pathlib import Path
import struct
import subprocess

from reference_lld import reference_lld


def run(command):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=60,
                            env={**os.environ, 'BALD_CACHE': '0'})
    return {'command': list(map(str, command)), 'status': result.returncode,
            'stdout': result.stdout.decode(errors='replace'),
            'stderr': result.stderr.decode(errors='replace')}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def headers(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 32)[0]
    stride, count = struct.unpack_from('<HH', data, 54)
    return [dict(zip(('type', 'flags', 'offset', 'vaddr', 'paddr', 'filesz', 'memsz', 'align'),
                     struct.unpack_from('<IIQQQQQQ', data, offset + i * stride)))
            for i in range(count)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--family', choices=['memory', 'flags'], required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    tools = {'ld': Path('/usr/bin/ld'), 'ld.lld': Path(reference_lld('ld.lld'))}
    for flavor in tools:
        alias = out / flavor
        alias.unlink(missing_ok=True)
        alias.symlink_to(bald)
    assembly = '.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n.section .note.GNU-stack,"",@progbits\n'
    (out / 'entry.s').write_text(assembly)
    compiled = run(['clang', '-c', out / 'entry.s', '-o', out / 'entry.o'])
    assert compiled['status'] == 0, compiled
    cases = []
    if args.family == 'memory':
        specs = [
            ('reverse', 'LENGTH = 0x1000, ORIGIN = 0x400000'),
            ('repeat-origin', 'ORIGIN = 0x800000, ORIGIN = 0x400000, LENGTH = 0x1000'),
            ('repeat-length', 'ORIGIN = 0x400000, LENGTH = 0x2000, LENGTH = 0x1000'),
            ('no-comma', 'ORIGIN = 0x400000 LENGTH = 0x1000'),
            ('ordinary', 'ORIGIN = 0x400000, LENGTH = 0x1000'),
            ('short', 'org = 0x400000, len = 0x1000'),
            ('shortest', 'o = 0x400000, l = 0x1000'),
            ('missing-length', 'ORIGIN = 0x400000'),
            ('missing-origin', 'LENGTH = 0x1000'),
        ]
    else:
        specs = [(x, x) for x in ['5', '7', '(1 + 4)', 'chosen',
                  'SIZEOF(.text) | 5', 'ALIGNOF(.text) | 5',
                  'ADDR(.text) | 5', '(. == 0 ? 5 : 6)',
                  '0 ? missing : 5', 'missing']]
    for flavor, reference in tools.items():
        for include in [False, True]:
            for name, expression in specs:
                case = out / f'case-{len(cases):03d}'
                case.mkdir(exist_ok=True)
                if args.family == 'memory':
                    directive = f'MEMORY {{ R : {expression} }}\n'
                    layout = 'SECTIONS { .text : { *(.text) } > R }\n'
                else:
                    directive = f'chosen = 5; PHDRS {{ text PT_LOAD FLAGS({expression}); }}\n'
                    layout = 'SECTIONS { . = 0x400000; .text : { *(.text) } :text }\n'
                (case / 'directive.ld').write_text(directive)
                text = (f'INCLUDE "{case / "directive.ld"}"\n' if include else directive) + layout
                (case / 'layout.ld').write_text(text)
                record = {'name': name, 'flavor': flavor, 'include': include,
                          'script': text, 'directive': directive, 'results': {}}
                for label, tool in [('reference', reference), ('candidate', out / flavor)]:
                    image = case / label
                    image.unlink(missing_ok=True)
                    result = run([tool, '-T', case / 'layout.ld', out / 'entry.o', '-o', image])
                    result['published'] = image.exists()
                    if result['status'] == 0:
                        assert image.exists(), result
                        result['sha256'] = digest(image)
                        result['phdrs'] = headers(image)
                        loads = [h for h in result['phdrs'] if h['type'] == 1]
                        assert loads and all(h['vaddr'] == 0x400000 for h in loads), result
                        if all(h['flags'] & 1 for h in loads) or name == '(. == 0 ? 5 : 6)':
                            result['execution'] = run([image])
                            expected = 7 if all(h['flags'] & 1 for h in loads) else -11
                            assert result['execution']['status'] == expected, result
                    else:
                        assert not image.exists(), result
                    record['results'][label] = result
                a, b = [record['results'][x] for x in ['reference', 'candidate']]
                if (a['status'] == 0) != (b['status'] == 0):
                    record['difference'] = 'acceptance'
                elif a['status'] == b['status'] == 0 and [h['flags'] for h in a['phdrs']] != [h['flags'] for h in b['phdrs']]:
                    record['difference'] = 'flags'
                else:
                    record['difference'] = None
                cases.append(record)
    report = {'family': args.family, 'build_source': args.build_source, 'assembly': assembly,
              'build': 'cargo build -q -p bald --profile ci-test --no-default-features',
              'tools': {k: {'path': str(v), 'sha256': digest(v), 'version': run([v, '--version'])}
                        for k, v in {**tools, 'bald': bald}.items()},
              'compile': compiled, 'cases': cases}
    (out / 'matrix.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'pairs': len(cases), 'differences': sum(bool(c['difference']) for c in cases),
                      'controls': sum(not c['difference'] for c in cases)}))
    for case in cases:
        if case['difference']:
            print(case['flavor'], case['include'], case['name'], case['difference'])


if __name__ == '__main__':
    main()
