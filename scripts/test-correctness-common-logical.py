#!/usr/bin/env python3
"""LLD -r logical COMMON ownership with no allocation flag; F324 supplement."""
import argparse
import gzip
import json
from pathlib import Path
import runpy

BASE = runpy.run_path(str(Path(__file__).with_name('test-correctness-crossref-ownership.py')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source', default='reference-only')
    parser.add_argument('--qemu-i386', type=Path)
    parser.add_argument('--keep-going', action='store_true')
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    driver = root / 'ld.lld'
    if args.bald:
        driver.unlink(missing_ok=True)
        driver.symlink_to(args.bald.resolve())
    rows = []
    try:
        for case in ['direct', 'common', 'chain-common', 'cli-common']:
            for bits in [32, 64]:
                assembly, layout, flags, _, _, _ = BASE['fixture']('common' if case == 'direct' else case, bits)
                flags = [flag for flag in flags if flag != '-d']
                if case == 'direct':
                    assembly = assembly.replace('pointer: .quad target', 'pointer: .quad obj').replace('pointer: .long target', 'pointer: .long obj')
                    layout = layout.replace('target = obj;', '')
                for route in ['direct', 'include', 'positional']:
                    for restriction, directive in [('both', 'NOCROSSREFS(.to .from)'), ('to', 'NOCROSSREFS_TO(.to .from)'), ('reverse', 'NOCROSSREFS_TO(.from .to)')]:
                        work = root / f'{case}-{bits}-{route}-{restriction}'
                        work.mkdir(exist_ok=True)
                        (work / 'input.s').write_text(assembly)
                        assert BASE['run'](['as', '--64' if bits == 64 else '--32', 'input.s', '-o', 'input.o'], work)['status'] == 0
                        for edit, restricted in enumerate([False, True, False]):
                            script = (directive + '\n' if restricted else '') + layout
                            (work / 'fragment.ld').write_text(script)
                            (work / 'script.ld').write_text('INCLUDE fragment.ld\n' if route == 'include' else script)
                            script_flags = ['script.ld'] if route == 'positional' else ['-T', 'script.ld']
                            row = dict(case=case, bits=bits, route=route, restriction=restriction, edit=edit,
                                       restricted=restricted, script=script, assembly=assembly)
                            rows.append(row)
                            try:
                                labels = ['reference'] if not args.bald else ['reference', 'fresh', 'retained']
                                for label in labels:
                                    image = work / label
                                    previous = image.read_bytes() if image.exists() else None
                                    if label != 'retained': image.unlink(missing_ok=True)
                                    worker = [args.lld.absolute(), '--threads=1'] if label == 'reference' else [driver, '--threads=1', '--no-fork']
                                    record = BASE['run']([*worker, '-r', *script_flags, *flags, 'input.o', '-o', label], work, work / 'cache' if label == 'retained' else '0')
                                    record['published'] = image.exists()
                                    row[label] = record
                                    assert (record['status'] == 0) == (not restricted or restriction == 'reverse'), row
                                    if record['status']:
                                        assert b'prohibited cross reference' in bytes.fromhex(record['stderr_hex']).lower() or b'NOCROSSREFS' in bytes.fromhex(record['stderr_hex']), row
                                        assert not image.exists() if label != 'retained' else not image.exists() or image.read_bytes() == previous, row
                                        continue
                                    record['elf'] = BASE['elf'](image)
                                    assert record['elf']['type'] == 1 and record['elf']['symbols']['obj']['section'] == 'COMMON', row
                                    record['sha256'] = BASE['digest'](image)
                                    (work / 'consumer.ld').write_text(layout)
                                    consumer = work / (label + '-gnu-consumer')
                                    consumer.unlink(missing_ok=True)
                                    consumed = BASE['run'](['/usr/bin/ld', '-m', 'elf_x86_64' if bits == 64 else 'elf_i386', '-T', 'consumer.ld', *flags, label, '-o', consumer.name], work)
                                    record['independent_gnu_consumer'] = consumed
                                    assert consumed['status'] == 0, row
                                    facts = BASE['elf'](consumer)
                                    pointer = bytes.fromhex(facts['sections']['.from']['bytes_hex'])
                                    assert int.from_bytes(pointer[:bits // 8], 'little') == facts['symbols']['obj']['value'], row
                                    if bits == 64 or args.qemu_i386:
                                        runtime = [consumer] if bits == 64 else [args.qemu_i386, consumer]
                                        consumed['runtime'] = BASE['run'](runtime, work)
                                        assert consumed['runtime']['status'] == 7, row
                                if args.bald and row['fresh']['status'] == 0:
                                    assert row['fresh']['sha256'] == row['retained']['sha256'], row
                                    row['partial_alias_metadata_equal'] = row['reference']['elf']['symbols'].get('target') == row['fresh']['elf']['symbols'].get('target')
                            except AssertionError as error:
                                row['failure'] = str(error)[-1200:]
                                print('FAILED', case, bits, route, restriction, edit, flush=True)
                                if not args.keep_going: raise
    finally:
        report = {'source': args.source, 'harness_sha256': BASE['digest'](Path(__file__)),
                  'candidate_sha256': BASE['digest'](args.bald) if args.bald else None,
                  'reference_only': not bool(args.bald), 'elf32_runtime': str(args.qemu_i386), 'rows': rows}
        with gzip.open(root / 'results.json.gz', 'wt') as output: json.dump(report, output, indent=2)
        print({'rows': len(rows), 'failures': sum('failure' in row for row in rows)}, flush=True)
    assert not any('failure' in row for row in rows)


if __name__ == '__main__':
    main()
