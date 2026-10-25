#!/usr/bin/env python3
"""F275: compare complete ELF retain/order links and cached list edits."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--baseline', type=Path)
    args = parser.parse_args()
    results = []
    with tempfile.TemporaryDirectory(prefix='bald-elf-list-repair-') as temporary:
        root = Path(temporary)
        def run(argv, cache='0'):
            result = subprocess.run(list(map(str, argv)), capture_output=True,
                                    env=dict(os.environ, BALD_CACHE=cache), timeout=90)
            assert result.returncode == 0, (argv, result.stderr)
            return result
        def symbols(path):
            data = run(['nm', '-n', path]).stdout
            return [line.split(b' T ', 1)[1] for line in data.splitlines() if b' T ' in line]
        source = root / 'input.s'
        source.write_text(''.join(f'.section .text.{i},"ax"\n.globl "{name}"\n"{name}": ret\n'
            for i, name in enumerate(['a', 'b', 'c', 'foo', 'bar', '#hash', 'two words'])))
        obj = root / 'input.o'
        run(['clang', '-c', source, '-o', obj])
        listing = root / 'list'
        cases = [('spaces', b'foo bar\n'), ('tab', b'foo\tbar\n'),
            ('internal-vt', b'foo\vbar\n'), ('ff', b'foo\fbar\n'),
            ('cr', b'foo\rbar\n'), ('hash', b'#hash\n'), ('padded-hash', b' \t#hash\n'),
            ('spaced-name', b'two words\n'), ('lines', b'foo\nbar\n'), ('one', b'foo\n'),
            ('padding', b' \tfoo \t\n'), ('crlf', b'foo\r\n'), ('empty', b'\n'),
            ('vt-leading', b'\vb\n'), ('vt-trailing', b'b\v\n'), ('vt-both', b'\vb\v\n'),
            ('vt-comment', b'\v#comment\nb\n'), ('nbsp', b'\xc2\xa0b\xc2\xa0\n')]
        for program in ['ld', 'ld.lld']:
            candidate = root / program
            candidate.symlink_to(args.bald.resolve())
            reference = 'ld' if program == 'ld' else reference_lld('ld.lld')
            for flag in ['--retain-symbols-file', '--symbol-ordering-file']:
                if flag == '--symbol-ordering-file' and program == 'ld':
                    continue
                for label, content in cases:
                    output = root / 'out'
                    expected = root / 'reference'
                    command = ['-shared', obj, flag + '=' + str(listing), '-o']
                    cache = str(root / 'cache')
                    listing.write_bytes(content)
                    run([reference, *command, expected])
                    run([candidate, *command, output], cache)
                    assert symbols(output) == symbols(expected), (program, flag, label, symbols(output), symbols(expected))
                    # Repeated warm link, edit the auxiliary file, then compare
                    # both retained and fresh routes to the same reference.
                    run([candidate, *command, output], cache)
                    listing.write_bytes(b'\vc\v\n')
                    run([reference, *command, expected])
                    run([candidate, *command, output], cache)
                    assert symbols(output) == symbols(expected), ('warm edit', program, flag, label)
                    run([candidate, *command, output])
                    assert symbols(output) == symbols(expected), ('fresh edit', program, flag, label)
                    results.append([program, flag, label])
        # Section-order consumers share this reader. Their documented gold
        # policy places matched input sections last; check exact byte names.
        for program in ['ld', 'ld.lld']:
            candidate = root / program
            output = root / 'section-out'
            command = ['-shared', obj, '--section-ordering-file=' + str(listing), '-o', output]
            for cache in ['0', str(root / 'section-cache')]:
                for content, moved in [(b'\v.text.1\v\n', b'b'), (b'\v.text.2\v\n', b'c')]:
                    listing.write_bytes(content)
                    run([candidate, *command], cache)
                    assert symbols(output)[-1] == moved, ('section order', program, content, symbols(output))
        if args.baseline:
            baseline = root / 'baseline' / 'ld.lld'
            baseline.parent.mkdir()
            baseline.symlink_to(args.baseline.resolve())
            listing.write_bytes(b'foo\nbar\na\nb\nc\n')
            command = ['-shared', obj, '--symbol-ordering-file=' + str(listing), '-o', root / 'perf']
            timings = {'baseline': [], 'candidate': []}
            tools = {'baseline': baseline, 'candidate': root / 'ld.lld'}
            for iteration in range(22):
                for label in (['baseline', 'candidate'] if iteration % 2 else ['candidate', 'baseline']):
                    start = time.perf_counter_ns()
                    run([tools[label], *command])
                    elapsed = time.perf_counter_ns() - start
                    if iteration > 1:
                        timings[label].append(elapsed)
            medians = {label: statistics.median(values) / 1e6 for label, values in timings.items()}
            print(json.dumps(dict(median_ms=medians, ratio=medians['candidate'] / medians['baseline'])))
    print(f'{len(results)} complete reference pairs passed, with repeated warm links and warm/fresh edits')


if __name__ == '__main__':
    main()
