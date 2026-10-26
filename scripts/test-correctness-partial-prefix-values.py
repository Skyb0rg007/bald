#!/usr/bin/env python3
"""Partial prefix symbols retain typed offsets when independently rebased."""
import argparse
import gzip
import hashlib
import json
import pathlib
import runpy

BASE = runpy.run_path(str(pathlib.Path(__file__).with_name('test-correctness-partial-orphan-counter.py')))
NAMES = ['marker', 'alias', 'provided', 'hidden', 'absolute', 'alias_after', 'absolute_after', 'before', 'seen']
BASE['elf'].__globals__['WANTED'].extend(name for name in NAMES if name not in BASE['elf'].__globals__['WANTED'])
BASE['consume'].__globals__['BASES'].update({'.text': 0x500000, '.bss': 0xa00000, '.data': 0xb00000})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=pathlib.Path, required=True)
    p.add_argument('--lld', type=pathlib.Path, required=True)
    p.add_argument('--out', type=pathlib.Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--qemu-i386', type=pathlib.Path, required=True)
    p.add_argument('--reference-only', action='store_true')
    p.add_argument('--modes', nargs='+', choices=['gnu', 'lld'], default=['gnu', 'lld'])
    p.add_argument('--routes', nargs='+', choices=['direct', 'include', 'positional'], default=['direct', 'include', 'positional'])
    args = p.parse_args()
    root = args.out.resolve()
    root.mkdir(exist_ok=True)
    rows = []
    for mode, reference in [('gnu', pathlib.Path('/usr/bin/ld')), ('lld', args.lld.absolute())]:
        if mode not in args.modes: continue
        driver = root / ('ld' if mode == 'gnu' else 'ld.lld')
        driver.unlink(missing_ok=True)
        driver.symlink_to(args.bald.resolve())
        for bits in [32, 64]:
            for context in (['after'] if mode == 'gnu' else ['top', 'sections', 'after']):
                for route in args.routes:
                    for delta in [0, 0x1000]:
                        work = root / f'{mode}-{bits}-{context}-{route}-{delta}'
                        work.mkdir(exist_ok=True)
                        pointer = '.long' if bits == 32 else '.quad'
                        assembly = '.text\n.globl _start\n_start:mov $1,%eax;mov $7,%ebx;int $0x80\n.section .ptrs,"aw"\n.globl pointers\npointers:\n' + '\n'.join(pointer + ' ' + name for name in NAMES) + '\n.section .note.GNU-stack,"",@progbits\n'
                        (work / 'entry.s').write_text(assembly)
                        assert BASE['run'](['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], work)['status'] == 0
                        for edit, absolute in enumerate([False, True, False]):
                            expr = ('ABSOLUTE(.)' if absolute else '.') + ' + ' + str(delta)
                            prefix = f'before = DEFINED(marker); marker = {expr}; alias = marker; PROVIDE(provided = marker); HIDDEN(hidden = marker); absolute = ABSOLUTE(.); seen = DEFINED(marker); '
                            script = (prefix if context == 'top' else '') + 'SECTIONS { ' + (prefix if context == 'sections' else '') + '.text 0x400000 : { *(.text) } ' + (prefix if context == 'after' else '') + 'alias_after = marker; absolute_after = ABSOLUTE(marker); .ptrs 0x401000 : { *(.ptrs) } /DISCARD/ : { *(.data .bss) } }'
                            (work / 'body.ld').write_text(script)
                            (work / 'layout.ld').write_text('INCLUDE body.ld' if route == 'include' else script)
                            flags = ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                            row = dict(mode=mode, bits=bits, context=context, route=route, delta=delta, edit=edit, absolute=absolute, script=script, assembly=assembly)
                            rows.append(row)
                            try:
                                for label, tool in ([('reference', reference)] if args.reference_only else [('reference', reference), ('fresh', driver), ('retained', driver)]):
                                    image = work / label
                                    if label != 'retained': image.unlink(missing_ok=True)
                                    worker_flags = (['--threads=1'] if mode == 'lld' else []) if label == 'reference' else ['--no-fork', '--threads=1']
                                    result = BASE['run']([tool, *worker_flags, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-r', '-u', 'provided', *flags, 'entry.o', '-o', label], work, work / 'cache' if label == 'retained' else '0')
                                    row[label] = result
                                    assert result['status'] == 0, result
                                    result['elf'] = BASE['elf'](image)
                                    result['sha256'] = hashlib.sha256(image.read_bytes()).hexdigest()
                                    BASE['consume'](image, row['reference']['elf'], bits, work, args.qemu_i386, NAMES)
                                    result['native_exit'] = 7
                                if not args.reference_only:
                                    for label in ['fresh', 'retained']:
                                        assert row[label]['elf']['symbols'] == row['reference']['elf']['symbols'], row
                                    assert row['fresh']['sha256'] == row['retained']['sha256'], row
                            except AssertionError as error:
                                row['failure'] = str(error)
                                print('FAILED', mode, bits, context, route, delta, edit, flush=True)
    report = {'source': args.source, 'candidate_sha256': None if args.reference_only else hashlib.sha256(args.bald.read_bytes()).hexdigest(), 'harness_sha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(), 'reference_only': args.reference_only, 'final_consumer_text_vma': '0x500000', 'partial_text_vma': '0x400000', 'rows': rows, 'passed': not any('failure' in row for row in rows)}
    with gzip.open(root / 'results.json.gz', 'wt') as output: json.dump(report, output, indent=2)
    print({'pairs': len(rows), 'failures': sum('failure' in row for row in rows)}, flush=True)
    raise SystemExit(not report['passed'])


if __name__ == '__main__':
    main()
