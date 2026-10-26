#!/usr/bin/env python3
"""Independent early-phase NOCROSSREFS oracle; records final ELF separately."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess

BASE = runpy.run_path(str(Path(__file__).with_name('test-correctness-crossref-ownership.py')))
# label, expression, earlier assignments, later assignments, LLD accepted,
# original input st_value, bytes in a separate preceding input section.
CASES = [
    ('dot', '.', '', '', True, 0, 0),
    ('aether-end-branch', '(. - 1) == 0 ? obj : ABSOLUTE(obj)', '', '', False, 0, 0),
    ('aether-end-then-add', '(. - 1) + 1 == 1 ? obj : ABSOLUTE(obj)', '', '', False, 0, 0),
    ('aether-forced-end-branch', '(ABSOLUTE(.) - 1) == 0 ? obj : ABSOLUTE(obj)', '', '', False, 0, 0),
    ('alias-end-branch', 'middle == 0 ? obj : ABSOLUTE(obj)', 'middle = . - 1;', '', False, 0, 0),
    ('alias-forced-end-branch', 'middle == 0 ? obj : ABSOLUTE(obj)', 'middle = ABSOLUTE(.) - 1;', '', False, 0, 0),
    ('aether-end-selected-dot', '(. - 1) == 0 ? . : obj', '', '', True, 0, 0),
    ('dot-plus-zero', '. + 0', '', '', True, 0, 0),
    ('dot-arithmetic', '. + 1 - 1', '', '', True, 0, 0),
    ('absolute-dot', 'ABSOLUTE(.)', '', '', True, 0, 0),
    ('addr', 'ADDR(.to)', '', '', False, 0, 0),
    ('object', 'obj', '', '', False, 0, 0),
    ('dot-false-condition', '. ? obj : ABSOLUTE(obj)', '', '', True, 0, 0),
    ('dot-zero-condition', '. == 0 ? obj : ABSOLUTE(obj)', '', '', False, 0, 0),
    ('addr-zero-condition', 'ADDR(.to) == 0 ? obj : ABSOLUTE(obj)', '', '', False, 0, 0),
    ('object-zero-condition', 'obj == 0 ? obj : ABSOLUTE(obj)', '', '', False, 0, 0),
    ('object-original-offset', 'obj == 8 ? obj : ABSOLUTE(obj)', '', '', False, 8, 0),
    ('object-original-not-placement', 'obj == 0 ? obj : ABSOLUTE(obj)', '', '', False, 0, 32),
    ('dot-cancellation', 'obj + (. - .)', '', '', False, 0, 0),
    ('selected-dot', '1 ? . : obj', '', '', True, 0, 0),
    ('selected-object', '0 ? . : obj', '', '', False, 0, 0),
    ('alias-dot', 'middle', 'middle = .;', '', True, 0, 0),
    ('alias-addr', 'middle', 'middle = ADDR(.to);', '', False, 0, 0),
    ('forward-placeholder', 'middle', '', 'middle = ADDR(.to);', True, 0, 0),
    ('defined-forward', 'DEFINED(middle) ? obj : ABSOLUTE(obj)', '', 'middle = ADDR(.to);', True, 0, 0),
    ('defined-earlier', 'DEFINED(middle) ? obj : ABSOLUTE(obj)', 'middle = ADDR(.to);', '', False, 0, 0),
    ('snapshot-before-dot-reassignment', 'middle', 'middle = ADDR(.to);', 'middle = .;', False, 0, 0),
    ('snapshot-before-addr-reassignment', 'middle', 'middle = .;', 'middle = ADDR(.to);', True, 0, 0),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source', default='reference-only')
    parser.add_argument('--modes', default='lld,gnu')
    parser.add_argument('--routes', default='direct,include')
    parser.add_argument('--phases', default='final,partial')
    parser.add_argument('--keep-going', action='store_true')
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    rows = []
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    drivers = {}
    if args.bald:
        for mode, basename in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            drivers[mode] = root / basename
            drivers[mode].unlink(missing_ok=True)
            drivers[mode].symlink_to(args.bald.resolve())
    try:
        for case, expression, prefix, suffix, lld_accepts, value, preceding in CASES:
            assembly, layout, _, _, _, _ = BASE['fixture']('alias', 64)
            assembly = assembly.replace('.globl obj\nobj:', f'.space {value}\n.globl obj\nobj:')
            for mode in args.modes.split(','):
                for route in args.routes.split(','):
                    for phase in args.phases.split(','):
                        work = root / f'{case}-{mode}-{route}-{phase}'
                        work.mkdir(exist_ok=True)
                        (work / 'input.s').write_text(assembly)
                        assert BASE['run'](['as', 'input.s', '-o', 'input.o'], work)['status'] == 0
                        inputs = ['input.o']
                        if preceding:
                            (work / 'prefix.s').write_text(f'.section .target,"aw"\n.space {preceding}\n')
                            assert BASE['run'](['as', 'prefix.s', '-o', 'prefix.o'], work)['status'] == 0
                            inputs.insert(0, 'prefix.o')
                        for edit, restricted in enumerate([False, True, False]):
                            body = layout.replace('target = obj;', prefix + f' target = {expression}; ' + suffix)
                            script = ('NOCROSSREFS_TO(.to .from)\n' if restricted else '') + body
                            (work / 'fragment.ld').write_text(script)
                            (work / 'script.ld').write_text('INCLUDE fragment.ld\n' if route == 'include' else script)
                            row = dict(case=case, expression=expression, mode=mode, route=route, phase=phase,
                                       edit=edit, restricted=restricted, script=script, assembly=assembly,
                                       original_st_value=value, preceding_input_bytes=preceding)
                            rows.append(row)
                            expected_undefined = mode == 'gnu' and phase == 'partial' and case == 'forward-placeholder'
                            row['reference_requires_prior_definition'] = expected_undefined
                            try:
                                labels = ['reference'] if not args.bald else ['reference', 'fresh', 'retained']
                                for label in labels:
                                    image = work / label
                                    previous = image.read_bytes() if image.exists() else None
                                    if label != 'retained':
                                        image.unlink(missing_ok=True)
                                    worker = [refs[mode]] if label == 'reference' else [drivers[mode], '--threads=1', '--no-fork']
                                    if label == 'reference' and mode == 'lld':
                                        worker += ['--threads=1']
                                    command = [*worker, *(['-r'] if phase == 'partial' else ['--emit-relocs']),
                                               '-T', 'script.ld', *inputs, '-o', label]
                                    result = BASE['run'](command, work, work / 'cache' if label == 'retained' else '0')
                                    result['published'] = image.exists()
                                    row[label] = result
                                    if result['status'] == 0:
                                        result['elf'] = BASE['elf'](image)
                                        result['sha256'] = BASE['digest'](image)
                                    else:
                                        assert not image.exists() if label != 'retained' else not image.exists() or image.read_bytes() == previous, row
                                        diagnostic = bytes.fromhex(result['stderr_hex']).lower()
                                        assert (b'undefined symbol' in diagnostic if expected_undefined else b'prohibited cross reference' in diagnostic or b'nocrossrefs' in diagnostic), row
                                if mode == 'lld':
                                    assert (row['reference']['status'] == 0) == (not restricted or lld_accepts), row
                                else:
                                    assert (row['reference']['status'] != 0) if expected_undefined else (restricted or row['reference']['status'] == 0), row
                                if args.bald:
                                    assert (row['reference']['status'] == 0) == (row['fresh']['status'] == 0) == (row['retained']['status'] == 0), row
                                    if row['fresh']['status'] == 0:
                                        assert row['fresh']['sha256'] == row['retained']['sha256'], row
                                        # Keep final metadata observations separate from the
                                        # pre-address diagnostic predicate being qualified.
                                        row['final_target_metadata_equal'] = row['reference']['elf']['symbols'].get('target') == row['fresh']['elf']['symbols'].get('target')
                            except AssertionError as error:
                                row['failure'] = str(error)[-1200:]
                                print('FAILED', case, mode, route, phase, edit, flush=True)
                                if not args.keep_going:
                                    raise
    finally:
        report = {'source': args.source, 'harness_sha256': BASE['digest'](Path(__file__)),
                  'candidate_sha256': BASE['digest'](args.bald) if args.bald else None,
                  'reference_only': not bool(args.bald), 'rows': rows,
                  'references': {mode: {'path': str(tool), 'sha256': BASE['digest'](tool),
                                        'version': BASE['run']([tool, '--version'], root)} for mode, tool in refs.items()}}
        with gzip.open(root / 'results.json.gz', 'wt') as output:
            json.dump(report, output, indent=2)
        print({'rows': len(rows), 'failures': sum('failure' in row for row in rows)}, flush=True)
    assert not any('failure' in row for row in rows)


if __name__ == '__main__':
    main()
