#!/usr/bin/env python3
"""Reference/native/fresh-retained qualification for F318-R3/F322/F327."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from reference_lld import reference_lld
import runpy
cases = runpy.run_path(str(Path(__file__).with_name("discover-correctness-overlay-contracts.py")))["cases"]

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument('--bald', required=True, type=Path)
ap.add_argument('--output', type=Path)
ap.add_argument('--elf32', action='store_true', help='Decode symbols instead of executing IA32 outputs')
ap.add_argument('--partial', action='store_true')
ap.add_argument('--shared', action='store_true')
ap.add_argument('--positional', action='store_true')
a = ap.parse_args()
report = []
mismatches = []
link_flags = (['-m', 'elf_i386'] if a.elf32 else []) + (['-r'] if a.partial else []) + (['-shared'] if a.shared else [])
script_flags = ['layout.ld'] if a.positional else ['-T', 'layout.ld']
compile_flags = ['-target', 'i386-linux-gnu'] if a.elf32 else []

def assembly_for_target(text):
    if a.elf32:
        for old, new in [('%rax', '%eax'), ('%edi', '%ebx'), ('mov $60,%eax', 'mov $1,%eax'), ('syscall', 'int $0x80')]:
            text = text.replace(old, new)
    return text

def execution(path, cwd):
    return None if a.elf32 or a.partial or a.shared else run([path], cwd).returncode

def run(argv, cwd, cache='off'):
    return subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True, timeout=30,
                          env=dict(os.environ, BALD_CACHE=str(cache)))

def symbols(path):
    p = run(['readelf', '-sW', path], path.parent)
    assert p.returncode == 0, p.stderr
    return {m[2]: int(m[1], 16) for line in p.stdout.decode().splitlines()
            if (m := re.match(r'\s*\d+:\s+([0-9a-f]+)\s+.*\s(\S+)$', line))
            and (m[2].startswith('__load_') or m[2] in ('marker', 'check', 'after'))}

def sections(path):
    p = run(['readelf', '-SW', path], path.parent)
    assert p.returncode == 0, p.stderr
    result = {}
    data = path.read_bytes()
    for line in p.stdout.decode().splitlines():
        words = line.split()
        for name in ('.one', '.two', '.o.ne', '.after'):
            if name in words:
                at = words.index(name)
                address, offset, size = [int(words[at + n], 16) for n in (2, 3, 4)]
                result[name] = [address, size, data[offset:offset + size].hex()]
    return result

with tempfile.TemporaryDirectory(prefix='bald-overlay-completion-') as directory:
    work = Path(directory)
    for name in ('ld', 'ld.lld'):
        (work / name).symlink_to(a.bald.resolve())
    all_cases = list(cases('grammar')) + list(cases('symbols'))
    base = '.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
    overlay = 'OVERLAY 0x500000 : AT(0x600000) { .one { BYTE(1) } .two { BYTE(2) } }'
    for symbol in ('__load_start_one', '__load_stop_one', '__load_start_two', '__load_stop_two'):
        strong = (f'.globl _start\n.text\n_start: mov ${symbol},%eax; '
                  'mov $60,%eax; mov $7,%edi; syscall\n')
        all_cases.append(('strong-object-' + symbol, strong, overlay, ''))
        all_cases.append(('object-definition-' + symbol,
                          base + f'.globl {symbol}\n.set {symbol},0x1234\n', overlay,
                          f'check = {symbol};'))
    all_cases.append(('sanitized-collision', base,
                      'OVERLAY 0x500000 : AT(0x600000) { .o.ne { BYTE(1) } .one { BYTE(2) } }',
                      'check = __load_start_one;'))
    all_cases.append(('empty-dot-absent', base, '', 'marker = .; .after : { BYTE(11) }'))
    all_cases += [('empty-dot', '.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n',
                   'OVERLAY 0x500000 : AT(0x900000) {}', 'marker = .; .after : { BYTE(11) }')]
    for members in ('', '.one { BYTE(1) }'):
        for number, (at, trailer) in enumerate([
            ('', '>RAM'), ('AT(0x900000)', '>RAM'), ('', 'AT>ROM'),
            ('', '>RAM AT>ROM'), ('', ':text'), ('', '=0x90'),
            ('AT(0x900000)', 'AT>ROM'),
        ]):
            all_cases.append((f'trailer-{bool(members)}-{number}', base,
                              f'OVERLAY 0x500000 : {at} {{ {members} }} {trailer}',
                              'marker = .; .after : { BYTE(11) } >RAM :text'))
    for number, members in enumerate(('.one {BYTE(1)} :text', '.one {BYTE(1)} =0x90',
                                       '.one {BYTE(1)}, .two {BYTE(2)}')):
        all_cases.append((f'member-{number}', base,
                          f'OVERLAY 0x500000 : AT(0x600000) {{ {members} }}', ''))
    all_cases.append(('trailer-absent', base, '', 'marker = .; .after : { BYTE(11) } >RAM :text'))
    for label, assembly, overlay, suffix in all_cases:
        (work / 'entry.s').write_text(assembly_for_target(assembly))
        p = run(['clang', *compile_flags, '-c', 'entry.s', '-o', 'entry.o'], work)
        assert p.returncode == 0, p.stderr
        memory = label.startswith('trailer-')
        prefix = ('MEMORY { RAM : ORIGIN = 0x400000, LENGTH = 0x10000000 ROM : ORIGIN = 0x900000, LENGTH = 0x10000 } PHDRS { text PT_LOAD FLAGS(5); } ' if memory else '')
        if label.startswith('member-'):
            prefix = 'PHDRS { text PT_LOAD FLAGS(5); } '
        text_trailer = ' >RAM :text ' if memory else (' :text ' if label.startswith('member-') else ' ')
        content = prefix + 'SECTIONS { .text 0x400000 : { *(.text) }' + text_trailer + overlay + ' ' + suffix + ' }\n'
        for route in ('direct', 'include'):
            (work / 'child.ld').write_text(content)
            (work / 'layout.ld').write_text(content if route == 'direct' else 'INCLUDE child.ld\n')
            for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', reference_lld('ld.lld'))]:
                records = []
                for side, linker in [('reference', reference), ('candidate', work / ('ld' if dialect == 'gnu' else 'ld.lld'))]:
                    out = work / side
                    out.unlink(missing_ok=True)
                    p = run([linker, *link_flags, *script_flags, 'entry.o', '-o', out], work)
                    record = {'ok': p.returncode == 0}
                    if p.returncode == 0:
                        record.update(exit=execution(out, work), symbols=symbols(out), sections=sections(out))
                    else:
                        assert not out.exists(), (label, dialect, side, p.stderr)
                    records.append(record)
                if records[0] != records[1]:
                    mismatches.append(dict(case=label, route=route, dialect=dialect, reference=records[0], candidate=records[1]))
                report.append(dict(case=label, route=route, dialect=dialect, result=records[1]))
    # Warm/fresh links after grammar, group shape and symbol-use edits at one pathname.
    for dialect in ('gnu', 'lld'):
        linker = work / ('ld' if dialect == 'gnu' else 'ld.lld')
        (work / 'entry.s').write_text(assembly_for_target('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'))
        assert run(['clang', *compile_flags, '-c', 'entry.s', '-o', 'entry.o'], work).returncode == 0
        for overlay in ('OVERLAY 0x500000 : {}', 'OVERLAY 0x600000 : AT(0x900000) {}',
                        'OVERLAY 0x600000 : { .one { BYTE(4) } }', 'OVERLAY 0x500000 : {}'):
            (work / 'layout.ld').write_text('SECTIONS { .text 0x400000 : { *(.text) } ' + overlay + ' after = .; }')
            for mode in ('warm', 'fresh'):
                out = work / mode
                if mode == 'fresh':
                    out.unlink(missing_ok=True)
                p = run([linker, *link_flags, '--incremental', *script_flags, 'entry.o', '-o', out], work,
                        work / 'cache' if mode == 'warm' else 'off')
                assert p.returncode == 0, (dialect, mode, p.stderr)
                assert execution(out, work) == (None if a.elf32 or a.partial or a.shared else 7)
            assert (work / 'warm').read_bytes() == (work / 'fresh').read_bytes(), (dialect, overlay)
    if not (a.partial or a.shared or a.positional):
        for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', reference_lld('ld.lld'))]:
            linker = work / ('ld' if dialect == 'gnu' else 'ld.lld')
            for overlay in ('', 'OVERLAY 0x500000 : {}',
                            'OVERLAY 0x600000 : AT(0x900000) {}',
                            'OVERLAY 0x500000 : { .one { BYTE(4) } }'):
                (work / 'layout.ld').write_text('SECTIONS { .text 0x400000 : { *(.text) } ' + overlay + ' .after : { BYTE(11) } }')
                outputs = []
                for name, tool in [('reference', reference), ('candidate', linker)]:
                    out = work / ('raw-' + name)
                    out.unlink(missing_ok=True)
                    p = run([tool, *link_flags, '--oformat=binary', '-T', 'layout.ld', 'entry.o', '-o', out], work)
                    assert p.returncode == 0, (dialect, overlay, p.stderr)
                    outputs.append(out.read_bytes())
                assert outputs[0] == outputs[1], (dialect, overlay, 'raw bytes')
                report.append(dict(case='raw-' + overlay, dialect=dialect,
                                   size=len(outputs[1]), sha256=hashlib.sha256(outputs[1]).hexdigest()))
# Preserve every full mismatch. Baseline placement defects are classified only
# when the identical field deltas reproduce with no OVERLAY in a matching fixture.
controls = {(m['case'], m['dialect'], m['route']): m for m in mismatches
            if m['case'] in ('empty-dot-absent', 'trailer-absent')}
baseline_mismatches = []
owned_mismatches = []

def delta_fields(mismatch):
    sides = []
    for key in ('reference', 'candidate'):
        record = mismatch[key]
        if not record['ok']:
            return None
        record = dict(record, sections=dict(record['sections']), symbols=dict(record['symbols']))
        after = record['sections'].pop('.after', None)
        marker = record['symbols'].pop('marker', None)
        if after is None or marker is None:
            return None
        sides.append((record, after, marker))
    ref, cand = sides
    if ref[0] != cand[0] or ref[1][1:] != cand[1][1:]:
        return None
    return cand[1][0] - ref[1][0], cand[2] - ref[2]

for mismatch in mismatches:
    name = mismatch['case']
    control_name = 'trailer-absent' if name.startswith('trailer-') else 'empty-dot-absent'
    control = controls.get((control_name, mismatch['dialect'], mismatch['route']))
    control_only = (a.shared or a.positional) and name in ('empty-dot-absent', 'trailer-absent')
    known_baseline = control_only or ((a.shared or a.positional) and mismatch['dialect'] == 'gnu'
                      and (name == 'empty-dot' or name.startswith('trailer-')
                           or name == 'empty-dot-absent')
                      and control is not None
                      and delta_fields(mismatch) is not None
                      and delta_fields(mismatch) == delta_fields(control))
    (baseline_mismatches if known_baseline else owned_mismatches).append(mismatch)
print(f'{len(report)} reference pairs, {len(owned_mismatches)} owned-contract mismatches, '
      f'{len(baseline_mismatches)} explicit no-OVERLAY baseline mismatches; 8 retained/fresh edits passed')
for mismatch in mismatches:
    print(mismatch)
if a.output:
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(dict(
        binary=str(a.bald.resolve()), binary_sha256=hashlib.sha256(a.bald.read_bytes()).hexdigest(),
        source=run(['git', 'rev-parse', 'HEAD'], Path(__file__).resolve().parent.parent).stdout.decode().strip(),
        link_flags=link_flags, script_flags=script_flags, rows=report, mismatches=mismatches, owned_mismatches=owned_mismatches, baseline_mismatches=baseline_mismatches, retained_pairs=8,
    ), indent=2) + '\n')

raise SystemExit(bool(owned_mismatches))
