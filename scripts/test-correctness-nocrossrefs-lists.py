#!/usr/bin/env python3
"""F320 frontend token identities: reference/native/partial/retained qualification."""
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
    rows, retained, discrepancies = [], [], []
    with tempfile.TemporaryDirectory(prefix='bald-nocrossrefs-lists-') as directory:
        work = Path(directory)

        def run(command, cache='off'):
            command = list(map(str, command))
            if Path(command[0]) == refs['ld.lld'] and refs['ld.lld'].name in ['lld', 'rust-lld']:
                command[1:1] = ['-flavor', 'gnu']
            p = subprocess.run(command, cwd=work, capture_output=True, timeout=60,
                               env={**os.environ, 'BALD_CACHE': cache})
            return dict(command=command, status=p.returncode,
                        stderr=p.stderr.decode(errors='backslashreplace'),
                        stdout=p.stdout.decode(errors='backslashreplace'))

        tools = {str(p): dict(sha256=digest(p), version=run([p, '--version'])['stdout'])
                 for p in [bald, *refs.values()]}
        for frontend in refs:
            (work / frontend).symlink_to(bald)
        for bits in [32, 64]:
            exit_code = ('mov $1,%eax; int $0x80' if bits == 32 else
                         'mov $60,%eax; syscall')
            argument = '%ebx' if bits == 32 else '%edi'
            assembly = ('.global _start\n.text\n_start: call helper; mov %eax,' + argument +
                        '; ' + exit_code + '\n.section .other,"ax"\nhelper: mov $7,%eax; ret\n')
            (work / 'start.s').write_text(assembly)
            assert run(['clang', f'-m{bits}', '-c', 'start.s', '-o', 'start.o'])['status'] == 0
            emulation = 'elf_i386' if bits == 32 else 'elf_x86_64'
            for frontend, reference in refs.items():
                for route in ['direct', 'include', 'positional']:
                    for partial in [False, True]:
                        for directive in ['NOCROSSREFS', 'NOCROSSREFS_TO']:
                            for comma_name in [False, True]:
                                source = '.text,source' if comma_name else '.text'
                                names = [source, '.other'] if directive == 'NOCROSSREFS' else ['.other', source]
                                variants = {
                                    'space': ' '.join(names), 'attached': ','.join(names),
                                    'comma-left': names[0] + ', ' + names[1],
                                    'comma-right': names[0] + ' ,' + names[1],
                                    'quoted': ' '.join('"' + n + '"' for n in names),
                                    'separated': ' , '.join(names),
                                    'leading': ', ' + ' '.join(names),
                                    'leading-attached': ',' + ' '.join(names),
                                    'doubled': ' , , '.join(names),
                                    'trailing': ' '.join(names) + ' ,',
                                    'comments': names[0] + '/* boundary */, ' + names[1],
                                    'spaced-comment': names[0] + ' /* boundary */ , ' + names[1],
                                    'comments-actual-name': ' '.join(n + '/* boundary */' if n == source else n for n in names),
                                }
                                for variant, operands in variants.items():
                                    output_source = source
                                    if variant == 'comments-actual-name':
                                        output_source += '/*' if frontend == 'ld.lld' else '/'
                                    fragment = directive + '(' + operands + ')\n'
                                    (work / 'fragment.ld').write_text(fragment)
                                    script = ('INCLUDE fragment.ld\n' if route == 'include' else fragment)
                                    script += ('SECTIONS { . = 0x400000; "' + output_source +
                                               '" : { *(.text) } .other : { *(.other) } }\n')
                                    (work / 'layout.ld').write_text(script)
                                    row = dict(bits=bits, frontend=frontend, route=route, partial=partial,
                                               directive=directive, comma_name=comma_name, variant=variant,
                                               script=script, fragment=fragment, assembly=assembly)
                                    for label, tool in [('reference', reference), ('candidate', work / frontend)]:
                                        image = work / label
                                        image.unlink(missing_ok=True)
                                        command = [tool, '-m', emulation, '-e', '_start']
                                        if partial:
                                            command.append('-r')
                                        command += (['layout.ld'] if route == 'positional' else ['-T', 'layout.ld'])
                                        command += ['start.o', '-o', image]
                                        result = run(command)
                                        result['published'] = image.exists()
                                        if result['status'] == 0:
                                            assert image.exists(), (row, result)
                                            result['sha256'] = digest(image)
                                            result['elf'] = run(['readelf', '-hSWls', image])['stdout']
                                            if bits == 64 and not partial:
                                                result['runtime_exit'] = run([image])['status']
                                                assert result['runtime_exit'] == 7, (row, result)
                                        else:
                                            assert result['stderr'], (row, result)
                                            assert not image.exists(), (row, result)
                                        row[label] = result
                                    if (row['reference']['status'] == 0) != (row['candidate']['status'] == 0):
                                        discrepancies.append({k: row[k] for k in ['bits', 'frontend', 'route', 'partial', 'directive', 'comma_name', 'variant']})
                                    rows.append(row)
        for frontend, reference in refs.items():
            for label, tool in [('reference', reference), ('candidate', work / frontend)]:
                image = work / ('retained-' + frontend + '-' + label)
                for operands in [', .other .text', '.other .text', '.other,.text', '".other" ".text"', '']:
                    script = ('NOCROSSREFS_TO(' + operands + ') SECTIONS { . = 0x400000; '
                              '.text : { *(.text) } .other : { *(.other) } }')
                    (work / 'layout.ld').write_text(script)
                    prior_sha = digest(image) if image.exists() else None
                    result = run([tool, '-T', 'layout.ld', '-e', '_start', 'start.o', '-o', image], str(image) + '.cache')
                    fresh_path = work / 'fresh'
                    fresh_path.unlink(missing_ok=True)
                    fresh = run([tool, '-T', 'layout.ld', '-e', '_start', 'start.o', '-o', fresh_path])
                    assert (result['status'] == 0) == (fresh['status'] == 0), result
                    result.update(frontend=frontend, label=label, script=script, prior_sha256=prior_sha)
                    if result['status'] == 0:
                        assert image.read_bytes() == fresh_path.read_bytes(), result
                        result['fresh_identical'] = True
                        result['runtime_exit'] = run([image])['status']
                        assert result['runtime_exit'] == 7, result
                    else:
                        assert not image.exists() or digest(image) == prior_sha, result
                    retained.append(result)
    report = dict(tools=tools, rows=rows, retained=retained, pairs=len(rows), discrepancies=discrepancies,
                  comparison='Acceptance, diagnostics/publication and native behavior. ELF metadata retained; unrelated layout differences are not asserted equal.')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} reference/candidate pairs; {len(discrepancies)} differences; {len(retained)} retained edits passed')
    assert not discrepancies, discrepancies


if __name__ == '__main__':
    main()
