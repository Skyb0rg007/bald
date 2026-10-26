#!/usr/bin/env python3
"""F318-R2/F321 reference/fresh/retained trailer and PHDR precedence qualification; stdlib only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from elf_facts import Elf


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def decode(path):
    elf = Elf(path.read_bytes())
    return dict(elf_class=64 if elf.is64 else 32, type=elf.type, machine=elf.machine,
                entry=elf.entry, count=elf.phnum, segments=elf.segments)


def compare_headers(row):
    a, b = (row[label]['headers'] for label in ['reference', 'candidate'])
    for field in ['elf_class', 'type', 'machine']:
        assert a[field] == b[field], (row, field)
    if row['partial']:
        assert a['count'] == b['count'] == 0, row
    else:
        assert a['count'] == b['count'], row
        for left, right in zip(a['segments'], b['segments']):
            assert left['type'] == right['type'], row
            assert left['flags'] == right['flags'], row
            if row['case'].startswith('phdr') and left['type'] == 0:
                assert left['paddr'] == right['paddr'], row
    row['header_comparison'] = 'Exact class/type/machine, declaration order/types/permissions, PHDR auxiliary physical addresses; unrelated layout excluded.'


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--collect-failures', action='store_true', help='Retain all bounded mismatches in the report, then fail')
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    bald = args.bald.resolve()
    refs = {'ld': Path('/usr/bin/ld'), 'ld.lld': args.lld.absolute()}
    rows = []
    cases = {}
    for name, trailer in {
        'region': '>ram :text', 'load': '>ram AT>rom :text', 'fill': '>ram :text =0x90',
        'all': '>ram AT>rom :text :aux =0x90', 'phdrs': ':text :aux',
        'repeat-region': '>ram >ram', 'conflict-region': '>ram >rom',
        'repeat-load': '>ram AT>rom AT>rom', 'conflict-load': '>ram AT>rom AT>ram',
        'load-before-region': 'AT>rom >ram', 'load-after-fill': '>ram =0x90 AT>rom',
        'repeat-fill': '=0x90 =0x91', 'region-after-phdr': ':text >ram',
        'load-after-phdr': '>ram :text AT>rom', 'phdr-after-fill': '=0x90 :text',
    }.items():
        cases['trailer-' + name] = ('FLAGS(5)', 'AT(0x800000)', trailer,
            name in ['region', 'load', 'fill', 'all', 'phdrs'])
    for name, flags, at in [
        ('first-rx', 'FLAGS(5) FLAGS(4)', 'AT(0x800000)'),
        ('first-r', 'FLAGS(4) FLAGS(5)', 'AT(0x800000)'),
        ('identical', 'FLAGS(5) FLAGS(5)', 'AT(0x800000) AT(0x800000)'),
        ('at-low', 'FLAGS(5)', 'AT(0x800000) AT(0x900000)'),
        ('at-high', 'FLAGS(5)', 'AT(0x900000) AT(0x800000)'),
        ('triple', 'FLAGS(5) FLAGS(4) FLAGS(6)', 'AT(0x800000) AT(0x900000) AT(0xa00000)'),
        ('discard-undefined', 'FLAGS(5) FLAGS(missing)', 'AT(0x800000)'),
        ('overwritten-undefined', 'FLAGS(missing) FLAGS(5)', 'AT(0x800000)'),
        ('overwritten-region', 'FLAGS(ORIGIN(missing)) FLAGS(5)', 'AT(0x800000)'),
        ('discard-division', 'FLAGS(5) FLAGS(1/0)', 'AT(0x800000)'),
        ('discard-division-at', 'FLAGS(5)', 'AT(0x800000) AT(1/0)'),
        ('discard-undefined-at', 'FLAGS(5)', 'AT(0x800000) AT(missing)'),
        ('malformed', 'FLAGS(5) FLAGS(1 + )', 'AT(0x800000)'),
    ]:
        cases['phdr-' + name] = (flags, at, ':text :aux', None)
    with tempfile.TemporaryDirectory(prefix='bald-phdr-list-repair-') as directory:
        work = Path(directory)

        def run(command, cache='off'):
            command = list(map(str, command))
            if Path(command[0]).name == 'rust-lld':
                command[1:1] = ['-flavor', 'gnu']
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
                        for name, (flags, at, trailer, valid) in cases.items():
                            fragment = ('MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 '
                                        'rom (rwx) : ORIGIN = 0x800000, LENGTH = 0x10000 } '
                                        'PHDRS { text PT_LOAD ' + flags + '; aux PT_NULL FLAGS(5) ' + at + '; }\n')
                            (work / 'fragment.ld').write_text(fragment)
                            script = fragment if route != 'include' else 'INCLUDE fragment.ld\n'
                            script += 'SECTIONS { .text : { *(.text) } ' + trailer + ' }\n'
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
                                if label == 'reference':
                                    expected_valid = result['status'] == 0
                                    if valid is not None: assert expected_valid == valid, (row, result)
                                issues = []
                                if (result['status'] == 0) != expected_valid: issues.append('acceptance differs')
                                if result['published'] != expected_valid: issues.append('publication differs')
                                if issues:
                                    assert args.collect_failures, (row, label, result)
                                    row.setdefault('failures', []).extend(issues)
                                if result['status'] == 0:
                                    result['sha256'] = digest(image)
                                    result['elf'] = run(['readelf', '-hlW', image])['stdout']
                                    result['headers'] = decode(image)
                                    if bits == 64 and not partial and all(h['flags'] & 1 for h in result['headers']['segments'] if h['type'] == 1):
                                        result['runtime_exit'] = run([image])['status']
                                        assert result['runtime_exit'] == 7, (row, label, result)
                                else:
                                    assert result['stderr'], (row, label, result)
                                row[label] = result
                            if all('headers' in row[label] for label in ['reference', 'candidate']):
                                try:
                                    compare_headers(row)
                                except AssertionError:
                                    assert args.collect_failures, row
                                    row.setdefault('failures', []).append('targeted ELF metadata differs')
                            rows.append(row)
        retained = []
        for frontend, reference in refs.items():
            for label, tool in [('reference', reference), ('candidate', work / frontend)]:
                image = work / ('retained-' + frontend + '-' + label)
                for flags, trailer, valid in [('FLAGS(5) FLAGS(5)', '>ram :text :aux', True),
                        ('FLAGS(5)', '>ram >ram', False),
                        ('FLAGS(5) FLAGS(5) FLAGS(5)', '>ram AT>rom :text :aux =0x90', True)]:
                    script = ('MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 rom (rwx) : ORIGIN = 0x800000, LENGTH = 0x10000 } '
                              'PHDRS { text PT_LOAD ' + flags + '; aux PT_NULL AT(0x800000) AT(0x900000); } '
                              'SECTIONS { .text : { *(.text) } ' + trailer + ' }')
                    (work / 'layout.ld').write_text(script)
                    prior = image.read_bytes() if image.exists() else None
                    result = run([tool, '-T', 'layout.ld', 'start.o', '-o', image], cache=str(image) + '.cache')
                    assert (result['status'] == 0) == valid, result
                    result.update(frontend=frontend, label=label, script=script)
                    if valid:
                        assert run([image])['status'] == 7
                        scratch = work / 'scratch'
                        fresh = run([tool, '-T', 'layout.ld', 'start.o', '-o', scratch])
                        assert fresh['status'] == 0 and image.read_bytes() == scratch.read_bytes(), result
                        result['fresh_identical'] = True
                    else:
                        assert not image.exists() or image.read_bytes() == prior, result
                    retained.append(result)
        warning_policy = []
        for frontend, reference in refs.items():
            for partial in [False, True]:
                for options in [[], ['--fatal-warnings'], ['--fatal-warnings', '--no-warnings']]:
                    script = ('PHDRS { text PT_LOAD FLAGS(5 + ORIGIN(missing)); } '
                              'SECTIONS { .text 0x400000 : { *(.text) } :text }')
                    (work / 'warning.ld').write_text(script)
                    row = dict(frontend=frontend, partial=partial, options=options, script=script)
                    for label, tool in [('reference', reference), ('candidate', work / frontend)]:
                        image = work / ('warning-' + label)
                        image.unlink(missing_ok=True)
                        result = run([tool, *options, *(['-r'] if partial else []), '-T', 'warning.ld', 'start.o', '-o', image])
                        result['published'] = image.exists()
                        if label == 'reference': expected_valid = result['status'] == 0
                        issues = []
                        if (result['status'] == 0) != expected_valid: issues.append('acceptance differs')
                        if result['published'] != expected_valid: issues.append('publication differs')
                        if frontend == 'ld' and ('memory region' in result['stderr']) != ('--no-warnings' not in options):
                            issues.append('missing-region diagnostic policy differs')
                        if issues:
                            assert args.collect_failures, (row, label, result, issues)
                            row.setdefault('failures', []).extend(issues)
                        if expected_valid and not partial and result['status'] == 0:
                            result['runtime_exit'] = run([image])['status']
                            assert result['runtime_exit'] == 7, (row, label, result)
                        row[label] = result
                    warning_policy.append(row)
    report = {'candidate_sha256': digest(bald), 'tools': tools, 'rows': rows,
              'retained': retained, 'warning_policy': warning_policy, 'pairs': len(rows),
              'failed_pairs': sum(bool(row.get('failures')) for row in rows + warning_policy),
              'native_executions': sum('runtime_exit' in r[k] for r in rows
                                       for k in ['reference', 'candidate'])}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} reference/candidate pairs, {report["failed_pairs"]} failures, {len(retained)} retained edit links')
    assert report['failed_pairs'] == 0, f'{report["failed_pairs"]} mismatching pairs retained in {args.output}'


if __name__ == '__main__':
    main()
