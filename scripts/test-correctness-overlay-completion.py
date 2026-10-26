#!/usr/bin/env python3
"""Reference/native/fresh-retained qualification for F318-R3/F322/F327."""
import argparse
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
a = ap.parse_args()
report = []

def run(argv, cwd, cache='off'):
    return subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True, timeout=30,
                          env=dict(os.environ, BALD_CACHE=str(cache)))

def symbols(path):
    p = run(['readelf', '-sW', path], path.parent)
    assert p.returncode == 0, p.stderr
    return {m[2]: int(m[1], 16) for line in p.stdout.decode().splitlines()
            if (m := re.match(r'\s*\d+:\s+([0-9a-f]+)\s+.*\s(\S+)$', line))
            and (m[2].startswith('__load_') or m[2] in ('marker', 'check', 'after'))}

with tempfile.TemporaryDirectory(prefix='bald-overlay-completion-') as directory:
    work = Path(directory)
    for name in ('ld', 'ld.lld'):
        (work / name).symlink_to(a.bald.resolve())
    all_cases = list(cases('grammar')) + list(cases('symbols'))
    all_cases += [('empty-dot', '.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n',
                   'OVERLAY 0x500000 : AT(0x900000) {}', 'marker = .; .after : { BYTE(11) }')]
    for label, assembly, overlay, suffix in all_cases:
        (work / 'entry.s').write_text(assembly)
        p = run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
        assert p.returncode == 0, p.stderr
        content = 'SECTIONS { .text 0x400000 : { *(.text) } ' + overlay + ' ' + suffix + ' }\n'
        for route in ('direct', 'include'):
            (work / 'child.ld').write_text(content)
            (work / 'layout.ld').write_text(content if route == 'direct' else 'INCLUDE child.ld\n')
            for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', reference_lld('ld.lld'))]:
                records = []
                for side, linker in [('reference', reference), ('candidate', work / ('ld' if dialect == 'gnu' else 'ld.lld'))]:
                    out = work / side
                    out.unlink(missing_ok=True)
                    p = run([linker, '-T', 'layout.ld', 'entry.o', '-o', out], work)
                    record = {'ok': p.returncode == 0}
                    if p.returncode == 0:
                        record.update(exit=run([out], work).returncode, symbols=symbols(out))
                    else:
                        assert not out.exists(), (label, dialect, side, p.stderr)
                    records.append(record)
                assert records[0] == records[1], (label, route, dialect, records)
                report.append(dict(case=label, route=route, dialect=dialect, result=records[1]))
    # Warm/fresh links after grammar, group shape and symbol-use edits at one pathname.
    for dialect in ('gnu', 'lld'):
        linker = work / ('ld' if dialect == 'gnu' else 'ld.lld')
        (work / 'entry.s').write_text('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        assert run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work).returncode == 0
        for overlay in ('OVERLAY 0x500000 : {}', 'OVERLAY 0x600000 : AT(0x900000) {}',
                        'OVERLAY 0x600000 : { .one { BYTE(4) } }', 'OVERLAY 0x500000 : {}'):
            (work / 'layout.ld').write_text('SECTIONS { .text 0x400000 : { *(.text) } ' + overlay + ' after = .; }')
            for mode in ('warm', 'fresh'):
                out = work / mode
                if mode == 'fresh':
                    out.unlink(missing_ok=True)
                p = run([linker, '--incremental', '-T', 'layout.ld', 'entry.o', '-o', out], work,
                        work / 'cache' if mode == 'warm' else 'off')
                assert p.returncode == 0, (dialect, mode, p.stderr)
                assert run([out], work).returncode == 7
            assert (work / 'warm').read_bytes() == (work / 'fresh').read_bytes(), (dialect, overlay)
print(f'{len(report)} reference/native pairs and 8 retained/fresh edits passed')
if a.output:
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
