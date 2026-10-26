#!/usr/bin/env python3
"""Check LLD partial prefix offsets, ABSOLUTE and arithmetic via GNU consumers."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy


EXPRESSIONS = [
    'marker', 'ABSOLUTE(marker)', 'marker + 1', '1 + marker',
    'marker - 1', '1 - marker', 'ABSOLUTE(marker) + 1',
    '1 + ABSOLUTE(marker)', 'ABSOLUTE(marker) - 0',
    'ABSOLUTE(marker) - 1', '1 - ABSOLUTE(marker)',
    'marker & 1', '1 & marker', 'marker | 1', '1 | marker',
    'marker ^ 1', '1 ^ marker', 'ABSOLUTE(marker) & 1',
    '1 & ABSOLUTE(marker)', 'ABSOLUTE(marker) | 1',
    '1 | ABSOLUTE(marker)', 'ABSOLUTE(marker) ^ 1',
    '1 ^ ABSOLUTE(marker)', 'ABSOLUTE(marker) + body',
    'body + ABSOLUTE(marker)', 'ABSOLUTE(marker) - body',
    'marker - ABSOLUTE(body)', 'ABSOLUTE(body) - marker',
    'ABSOLUTE(ABSOLUTE(marker) - 1)', '(marker - 1) + 1',
    'ABSOLUTE(marker - 1) + 1', 'ABSOLUTE(marker) - 1 + 1',
    'ABSOLUTE(ABSOLUTE(marker) - 1) + 1', '(marker - 1) * 2',
    '(marker - 1) | 1', '(marker - 1) == 0',
]
DIRECT = {
    'direct_sub0': 'ABSOLUTE(.) - 0',
    'direct_sub1': 'ABSOLUTE(.) - 1',
    'direct_add1': 'ABSOLUTE(.) + 1',
    'direct_bit': 'ABSOLUTE(.) | 1',
}
NAMES = ['marker', 'body', *DIRECT, *[f'e{i}' for i in range(len(EXPRESSIONS))]]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--qemu-i386', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source', default='reference-only')
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    lld = args.lld.absolute()
    helper = Path(__file__).with_name('test-correctness-partial-orphan-counter.py')
    base = runpy.run_path(str(helper))
    base['elf'].__globals__['WANTED'] = NAMES
    base['consume'].__globals__['BASES'].update({'.text': 0x500000, '.info': 0})
    run = base['run']
    consumer_calls = []

    def tracked(command, cwd, cache='0'):
        result = run(command, cwd, cache)
        consumer_calls.append(result)
        return result

    base['consume'].__globals__['run'] = tracked
    rows = []
    report = {
        'source': args.source,
        'tools': {str(path): digest(path) for path in [
            lld, args.qemu_i386, Path('/usr/bin/ld')]},
        'harness_sha256': digest(Path(__file__)),
        'consumer_helper_sha256': digest(helper),
        'expected_producer_cells': 8,
        'expressions_per_cell': len(NAMES),
        'reference_only': args.bald is None,
        'candidate_sha256': digest(args.bald) if args.bald else None,
        'rows': rows,
    }
    driver = root / 'ld.lld'
    if args.bald:
        driver.unlink(missing_ok=True)
        driver.symlink_to(args.bald.resolve())

    for bits in [32, 64]:
        for delta in [0, 0x1000]:
            for info in [False, True]:
                work = root / f'{bits}-{delta}-{info}'
                work.mkdir(exist_ok=True)
                pointer = '.long' if bits == 32 else '.quad'
                assembly = (
                    '.text\n.globl _start\n'
                    '_start:mov $1,%eax;mov $7,%ebx;int $0x80\n'
                    '.section .ptrs,"aw"\n.globl pointers\npointers:\n'
                    + '\n'.join(pointer + ' ' + name for name in NAMES)
                    + '\n.section .note.GNU-stack,"",@progbits\n')
                (work / 'entry.s').write_text(assembly)
                assembled = run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], work)
                assert assembled['status'] == 0, assembled
                script = (
                    f'marker = . + {delta}; '
                    + ''.join(f'{name} = {expr}; ' for name, expr in DIRECT.items())
                    + 'SECTIONS { '
                    + ('.info 0 (INFO) : { BYTE(1) } ' if info else '')
                    + '.text 0x400000 : { *(.text) } body = .; '
                    + ''.join(f'e{i} = {expr}; ' for i, expr in enumerate(EXPRESSIONS))
                    + '.ptrs 0x401000 : { *(.ptrs) } '
                    + '/DISCARD/ : { *(.data .bss) } }')
                (work / 'layout.ld').write_text(script)
                row = {
                    'bits': bits, 'delta': delta, 'first_nonalloc': info,
                    'script': script, 'assembly': assembly,
                    'assembly_command': assembled,
                    'expressions': dict(zip(
                        [f'e{i}' for i in range(len(EXPRESSIONS))], EXPRESSIONS)),
                }
                rows.append(row)
                arms = [('reference', lld)]
                if args.bald:
                    arms += [('fresh', driver), ('retained', driver),
                             ('retained-warm', driver)]
                for label, tool in arms:
                    output = work / ('retained' if label.startswith('retained') else label)
                    if label != 'retained-warm':
                        output.unlink(missing_ok=True)
                    flags = ['--threads=1'] if label == 'reference' else [
                        '--no-fork', '--threads=1', '--incremental']
                    command = [tool, *flags, '-m',
                               'elf_i386' if bits == 32 else 'elf_x86_64',
                               '-r', '-T', 'layout.ld', 'entry.o', '-o', output.name]
                    result = run(command, work,
                                 work / 'cache' if label.startswith('retained') else '0')
                    row[label] = result
                    try:
                        assert result['status'] == 0, result
                        result['elf'] = base['elf'](output)
                        result['sha256'] = digest(output)
                        expected = row['reference']['elf']
                        before = len(consumer_calls)
                        try:
                            base['consume'](output, expected, bits, work,
                                            args.qemu_i386, NAMES)
                            result['native_exit'] = 7
                        finally:
                            result['consumer_commands'] = consumer_calls[before:]
                        assert result['elf']['symbols'] == expected['symbols'], result
                        if label.startswith('retained'):
                            cache = work / 'cache'
                            result['cache_bytes'] = (cache.stat().st_size if cache.is_file()
                                                     else sum(path.stat().st_size
                                                              for path in cache.rglob('*')
                                                              if path.is_file()))
                            assert result['cache_bytes'] > 0, result
                            assert result['sha256'] == row['fresh']['sha256'], result
                    except AssertionError as error:
                        result['failure'] = str(error)[-5000:]
                        print('FAILED', bits, delta, info, label, flush=True)
                report['actual_producer_cells'] = len(rows)
                report['failures'] = sum(
                    'failure' in arm for cell in rows for arm in cell.values()
                    if isinstance(arm, dict))
                report['passed'] = report['failures'] == 0
                (root / 'results.json.gz').write_bytes(gzip.compress(
                    (json.dumps(report, indent=2) + '\n').encode(), mtime=0))
                print('CELL', bits, delta, info, report['failures'], flush=True)
    assert report['actual_producer_cells'] == report['expected_producer_cells']
    print('DONE', len(rows), len(NAMES), report['passed'], flush=True)
    raise SystemExit(not report['passed'])


if __name__ == '__main__':
    main()
