#!/usr/bin/env python3
"""F323 reference/fresh/retained PHDRS grammar qualification; stdlib only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    bald = args.bald.resolve()
    refs = {'ld': Path('/usr/bin/ld'), 'ld.lld': args.lld.absolute()}
    rows = []
    cases = {
        'empty': ('', True),
        'comments': ('/* ; */', True),
        'single': ('text PT_LOAD FLAGS(5);', True),
        'adjacent': ('text PT_LOAD FLAGS(5); other PT_NULL;', True),
        'comment-boundary': ('text PT_LOAD FLAGS(5);/* ; */other PT_NULL;', True),
        'empty-semicolon': (';', False),
        'leading': (';text PT_LOAD FLAGS(5);', False),
        'trailing': ('text PT_LOAD FLAGS(5);;', False),
        'between': ('text PT_LOAD FLAGS(5);;other PT_NULL;', False),
        'comment-empty': ('text PT_LOAD FLAGS(5);/* ; */;other PT_NULL;', False),
        'missing-terminator': ('text PT_LOAD FLAGS(5)', False),
    }
    with tempfile.TemporaryDirectory(prefix='bald-phdr-list-repair-') as directory:
        work = Path(directory)

        def run(command, cache='off'):
            command = list(map(str, command))
            p = subprocess.run(command, cwd=work, capture_output=True, timeout=60,
                               env={**os.environ, 'BALD_CACHE': cache})
            return {'command': command, 'status': p.returncode,
                    'stderr': p.stderr.decode(errors='backslashreplace'),
                    'stdout': p.stdout.decode(errors='backslashreplace')}

        tools = {str(p): {'sha256': digest(p), 'version': run([p, '--version'])['stdout']}
                 for p in [bald, *refs.values()]}
        for name in refs:
            (work / name).symlink_to(bald)
        for bits in [32, 64]:
            code = ('mov $1,%eax; mov $7,%ebx; int $0x80' if bits == 32 else
                    'mov $60,%eax; mov $7,%edi; syscall')
            assembly = '.global _start\n.text\n_start: ' + code + '\n'
            (work / 'start.s').write_text(assembly)
            compile_result = run(['clang', f'-m{bits}', '-c', 'start.s', '-o', 'start.o'])
            assert compile_result['status'] == 0, compile_result
            for frontend, reference in refs.items():
                for route in ['direct', 'include', 'positional']:
                    for partial in [False, True]:
                        for name, (body, valid) in cases.items():
                            fragment = 'PHDRS { ' + body + ' }\n'
                            (work / 'fragment.ld').write_text(fragment)
                            script = fragment if route != 'include' else 'INCLUDE fragment.ld\n'
                            selector = ':text' if 'text PT_LOAD' in body else ''
                            script += ('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; '
                                       '.text : { *(.text) } ' + selector + ' }\n')
                            (work / 'layout.ld').write_text(script)
                            row = dict(bits=bits, frontend=frontend, route=route,
                                       partial=partial, case=name, script=script,
                                       fragment=fragment, assembly=assembly,
                                       object_sha256=digest(work / 'start.o'))
                            for label, tool in [('reference', reference), ('candidate', work / frontend)]:
                                image = work / label
                                image.unlink(missing_ok=True)
                                command = [tool, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64']
                                if partial:
                                    command.append('-r')
                                command += (['layout.ld'] if route == 'positional' else ['-T', 'layout.ld'])
                                command += ['start.o', '-o', image]
                                result = run(command)
                                result['published'] = image.exists()
                                assert (result['status'] == 0) == valid, (row, label, result)
                                assert result['published'] == valid, (row, label, result)
                                if valid:
                                    result['sha256'] = digest(image)
                                    result['elf'] = run(['readelf', '-hlW', image])['stdout']
                                    if bits == 64 and not partial:
                                        result['runtime_exit'] = run([image])['status']
                                        assert result['runtime_exit'] == 7, (row, label, result)
                                else:
                                    assert result['stderr'], (row, label, result)
                                row[label] = result
                            rows.append(row)
        retained = []
        for frontend, reference in refs.items():
            for label, tool in [('reference', reference), ('candidate', work / frontend)]:
                image = work / ('retained-' + frontend + '-' + label)
                for body, valid in [('text PT_LOAD FLAGS(5);', True),
                                    ('text PT_LOAD FLAGS(5);;', False),
                                    ('text PT_LOAD FLAGS(5); other PT_NULL;', True),
                                    ('text PT_LOAD FLAGS(5);', True)]:
                    script = ('PHDRS { ' + body + ' } SECTIONS { . = 0x400000; '
                              '.text : { *(.text) } :text }')
                    (work / 'layout.ld').write_text(script)
                    result = run([tool, '-T', 'layout.ld', 'start.o', '-o', image], cache=str(image) + '.cache')
                    assert (result['status'] == 0) == valid, result
                    result.update(frontend=frontend, label=label, script=script)
                    if valid:
                        result['runtime_exit'] = run([image])['status']
                        assert result['runtime_exit'] == 7, result
                        scratch = work / 'scratch'
                        fresh = run([tool, '-T', 'layout.ld', 'start.o', '-o', scratch])
                        assert fresh['status'] == 0, fresh
                        assert image.read_bytes() == scratch.read_bytes(), result
                        result['fresh_identical'] = True
                    retained.append(result)
    report = {'candidate_sha256': digest(bald), 'tools': tools, 'rows': rows,
              'retained': retained, 'pairs': len(rows),
              'native_executions': sum('runtime_exit' in r[k] for r in rows
                                       for k in ['reference', 'candidate'])}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} reference/candidate pairs and {len(retained)} retained edit links passed')


if __name__ == '__main__':
    main()
