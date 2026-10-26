#!/usr/bin/env python3
"""Mixed explicit/positional LLD scripts, typed metadata and native consumers."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--bald', type=Path)
p.add_argument('--source', default='reference-only')
p.add_argument('--lld', type=Path, required=True)
p.add_argument('--qemu-i386', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
a = p.parse_args()
root = a.out.resolve()
root.mkdir(parents=True, exist_ok=True)
decode = runpy.run_path(str(Path(__file__).with_name('test-correctness-partial-orphan-counter.py')))['elf']
decode.__globals__['WANTED'] = ['prior', 'first_data', 'marker', 'alias', 'provided', 'hidden']
driver = root / 'ld.lld'
if a.bald:
    driver.unlink(missing_ok=True)
    driver.symlink_to(a.bald.resolve())


def run(command, work, cache='0'):
    result = subprocess.run(list(map(str, command)), cwd=work, capture_output=True, timeout=60,
                            env={**os.environ, 'BALD_CACHE': str(cache), 'RAYON_NUM_THREADS': '1'})
    return {'command': list(map(str, command)), 'status': result.returncode,
            'stderr_hex': result.stderr.hex(), 'stdout_hex': result.stdout.hex()}


def consume(image, bits, partial, work):
    if partial:
        (work / 'consumer.ld').write_text('ENTRY(_start) SECTIONS { .text 0x500000 : { *(.text) } .first 0x600000 : { *(.first) } .second 0x601000 : { *(.second) } .data 0x700000 : { *(.data) } .bss 0x710000 : { *(.bss) } }')
        command = ['/usr/bin/ld', '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-T', 'consumer.ld', image, '-o', str(image) + '.native']
        linked = run(command, work)
        if linked['status']:
            return {'final_link': linked}
        target = Path(str(image) + '.native')
    else:
        linked, target = None, image
    return {'final_link': linked, 'execution': run(([a.qemu_i386] if bits == 32 else []) + [target], work)}


rows = []
priors = {
    'empty': 'SECTIONS {}',
    'assign': 'prior = 7; SECTIONS {}',
    'regions': 'MEMORY { RAM (rwx) : ORIGIN = 0x300000, LENGTH = 0x200000 } SECTIONS {}',
    'nonempty': 'SECTIONS { .first 0x300000 : { first_data = .; BYTE(1); } }',
    'topassign': 'prior = 7;',
}
for label, first in priors.items():
    for route in ['direct', 'positional']:
        for bits in [32, 64]:
            for partial in [False, True]:
                work = root / f'{label}-{route}-{bits}-{partial}'
                work.mkdir(exist_ok=True)
                region = ' >RAM' if label == 'regions' else ''
                second = f'ENTRY(_start) SECTIONS {{ .text 0x400000 : {{ *(.text) }}{region} .second 0x401000 : {{ marker = .; BYTE(8); }}{region} }} alias = marker; PROVIDE(provided = marker); HIDDEN(hidden = marker);'
                code = '.text\n.globl _start\n_start:\ncmpb $8,marker\njne bad\n'
                for name in ['alias', 'provided', 'hidden']:
                    code += (f'movabs ${name},%rax\nmovabs $marker,%rdx\ncmp %rdx,%rax\n' if bits == 64 else f'mov ${name},%eax\ncmp $marker,%eax\n') + 'jne bad\n'
                if label in ['assign', 'topassign']:
                    code += 'mov $prior,%eax\ncmp $7,%eax\njne bad\n'
                if label == 'nonempty':
                    code += 'cmpb $1,first_data\njne bad\n'
                code += ('mov $7,%edi\nmov $60,%eax\nsyscall\nbad:mov $11,%edi\nmov $60,%eax\nsyscall\n' if bits == 64 else 'mov $7,%ebx\nmov $1,%eax\nint $0x80\nbad:mov $11,%ebx\nmov $1,%eax\nint $0x80\n') + '.section .note.GNU-stack,"",@progbits\n'
                (work / 'first.ld').write_text(first)
                (work / 'second.ld').write_text(second)
                (work / 'entry.s').write_text(code)
                assembled = run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], work)
                assert assembled['status'] == 0, assembled
                row = {'label': label, 'route': route, 'bits': bits, 'partial': partial, 'first': first, 'second': second, 'assembly': code, 'records': {}, 'failures': []}
                rows.append(row)
                arms = [('reference', a.lld)] + ([('fresh', driver), ('retained', driver), ('warm', driver)] if a.bald else [])
                for arm, tool in arms:
                    image = work / ('retained' if arm == 'warm' else arm)
                    cache = work / 'cache' if arm in ['retained', 'warm'] else '0'
                    command = [tool, '--threads=1', *([] if arm == 'reference' else ['--no-fork']), '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', *(['-r'] if partial else []), '-T', 'first.ld', *(['-T'] if route == 'direct' else []), 'second.ld', 'entry.o', '-o', image]
                    result = run(command, work, cache)
                    row['records'][arm] = result
                    if result['status']:
                        row['failures'].append(arm + ':producer')
                        continue
                    result['elf'] = decode(image)
                    result['sha256'] = hashlib.sha256(image.read_bytes()).hexdigest()
                    result['native'] = consume(image, bits, partial, work)
                    if result['native'].get('execution', {}).get('status') != 7:
                        row['failures'].append(arm + ':native')
                    if arm != 'reference' and result['elf']['symbols'] != row['records']['reference']['elf']['symbols']:
                        row['failures'].append(arm + ':symbols')
                    if arm in ['retained', 'warm']:
                        cp = Path(cache)
                        result['cache_bytes'] = sum(f.stat().st_size for f in cp.rglob('*') if f.is_file()) if cp.is_dir() else cp.stat().st_size if cp.exists() else 0
                        if not result['cache_bytes']:
                            row['failures'].append(arm + ':cache')
                if a.bald and all(row['records'][arm]['status'] == 0 for arm in ['fresh', 'retained', 'warm']):
                    if len({row['records'][arm]['sha256'] for arm in ['fresh', 'retained', 'warm']}) != 1:
                        row['failures'].append('retained:bytes')
                print(label, route, bits, partial, row['failures'], flush=True)
report = {'source': a.source, 'candidate_sha256': hashlib.sha256(a.bald.read_bytes()).hexdigest() if a.bald else None, 'reference_sha256': hashlib.sha256(a.lld.read_bytes()).hexdigest(), 'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'expected_rows': 40, 'rows': rows, 'actual_rows': len(rows), 'failures': sum(bool(r['failures']) for r in rows)}
with gzip.open(root / 'results.json.gz', 'wt') as output:
    json.dump(report, output, indent=2)
print({'rows': len(rows), 'failures': report['failures']}, flush=True)
raise SystemExit(bool(report['failures']))
