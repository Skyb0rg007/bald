#!/usr/bin/env python3
"""F39 ordered ELF definitions: acceptance, metadata and selected runtime payload."""
import itertools
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from reference_lld import reference_lld

BINARY = Path(sys.argv[1]).resolve()
mismatches = []
localized_controls = 0
with tempfile.TemporaryDirectory(prefix='bald-f39-') as temporary:
    root = Path(temporary)
    (root / 'bald').symlink_to(BINARY)
    (root / 'ld.lld').symlink_to(BINARY)
    environment = dict(os.environ, BALD_CACHE='off', BALD_RELINK_CACHE='off')

    def run(args):
        return subprocess.run(list(map(str, args)), cwd=root, env=environment,
                              capture_output=True, timeout=30)

    (root / 'entry.s').write_text('.text\n.globl _start\n'
                                  '_start: mov foo(%rip),%edi; mov $60,%eax; syscall\n')
    result = run(['as', 'entry.s', '-o', 'entry.o'])
    assert result.returncode == 0, result.stderr
    for index, kind, hidden in itertools.product(range(4), 'wguc', [False, True]):
        source = (f'.data\n.globl foo\n.type foo,@object\nfoo: .long {30 + index}\n'
                  '.size foo,4\n')
        if kind == 'w':
            source += '.weak foo\n'
        if kind == 'u':
            source += '.type foo,@gnu_unique_object\n'
        if kind == 'c':
            source = '.comm foo,8,16\n'
        if hidden:
            source += '.hidden foo\n'
        name = f'{kind}{index}' + ('h' if hidden else '')
        (root / f'{name}.s').write_text(source)
        result = run(['as', f'{name}.s', '-o', f'{name}.o'])
        assert result.returncode == 0, result.stderr
    checked = 0
    for length in [3, 4]:
        for history, muldefs, personality, hidden in itertools.product(
                itertools.product('wguc', repeat=length), [False, True], ['gnu', 'lld'], [False, True]):
            objects = [f'{kind}{i}' + ('h' if hidden and i == 1 else '') + '.o'
                       for i, kind in enumerate(history)]
            args = ['entry.o', *objects, '-o', 'out']
            if muldefs:
                args += ['--allow-multiple-definition']
            observations = []
            linkers = (['ld', root / 'bald'] if personality == 'gnu'
                       else [reference_lld('ld.lld'), root / 'ld.lld'])
            for linker in linkers:
                process_flags = ['--no-fork'] if Path(linker).parent == root else []
                result = run([linker, *process_flags, *args])
                value = symbol = None
                if result.returncode == 0:
                    value = run([root / 'out']).returncode
                    assert 0 <= value <= 33, (history, value)
                    text = run(['readelf', '-sW', 'out']).stdout.decode()
                    symbol = next(tuple(line.split()[2:6]) for line in text.splitlines()
                                  if line.split() and line.split()[-1] == 'foo')
                observations.append((result.returncode == 0, value, symbol))
            # Existing output policy localizes hidden final-executable
            # symbols in Bald; GNU ld retains their original binding here.
            # Keep this split explicit; runtime payload, size, type and
            # visibility must still agree, and default bindings remain exact.
            expected, actual = observations
            if (personality == 'gnu' and expected[0] and actual[0]
                    and expected[2][-1] == 'HIDDEN' and actual[2][2:] == ('LOCAL', 'HIDDEN')
                    and expected[2][:2] == actual[2][:2] and expected[1] == actual[1]):
                localized_controls += 1
                actual = (actual[0], actual[1], expected[2])
            if expected != actual:
                mismatches.append((history, muldefs, personality, hidden, observations))
                print(mismatches[-1], flush=True)
            checked += 1
    print(f'{checked} three/four-definition histories checked against GNU ld and LLD; '
          f'{localized_controls} explicit hidden-localization controls')
assert not mismatches, f'{len(mismatches)} mismatched provider histories'
