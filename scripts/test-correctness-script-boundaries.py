#!/usr/bin/env python3
"""F299/F289-R1/F300: large scripts and exact native output destinations."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from reference_lld import reference_lld

binary = Path(sys.argv[1]).resolve()
checks = 0
with tempfile.TemporaryDirectory(prefix='bald-script-boundaries-') as tmp:
    root = Path(tmp)
    (root/'entry.s').write_text('.text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
    subprocess.run(['as', 'entry.s', '-o', 'entry.o'], cwd=root, check=True)
    (root/'empty.s').write_text('.section .note.GNU-stack,"",@progbits\n')
    subprocess.run(['as', 'empty.s', '-o', 'generated_command_list_empty_object.o'], cwd=root, check=True)
    layout = b'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
    for lld in [False, True]:
        for explicit in [False, True]:
            flags = (['-flavor', 'gnu'] if lld else []) + ['--no-fork', '--threads=1']
            route = ['-T', 'case.ld'] if explicit else ['case.ld']
            def run(extra=(), cache='off'):
                return subprocess.run([str(binary), *flags, *route, *extra], cwd=root,
                                      env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=30)
            for size in [1048575, 1048576, 1048577, 2097152]:
                prefix = b'INPUT(entry.o)\n' + layout + b'/*'
                data = prefix + b'x'*(size-len(prefix)-2) + b'*/'
                (root/'case.ld').write_bytes(data)
                p = run(['-o', 'large'])
                assert p.returncode == 0, p.stderr
                assert subprocess.run([root/'large']).returncode == 7
                checks += 1
            generated = b'INPUT(generated_command_list_empty_object.o)\n'*24000+b'INPUT(entry.o)\n'+layout
            assert len(generated) > 1048576
            (root/'case.ld').write_bytes(generated)
            p = run(['-o', 'large'])
            assert p.returncode == 0, p.stderr
            assert subprocess.run([root/'large']).returncode == 7
            checks += 1
            for override in [False, True]:
                # Reuse one script/output/cache path across edits and restoration.
                for name in [b'plain', 'caf\u00e9'.encode(), b'raw\xff', b'raw\xc3', 'raw\ufffd'.encode(), b'plain']:
                    data = b'OUTPUT("'+name+b'")\nINPUT(entry.o)\n'+layout
                    (root/'case.ld').write_bytes(data)
                    expected = b'override' if override else name if explicit or lld else b'a.out'
                    choices = [b'plain', 'caf\u00e9'.encode(), b'raw\xff', b'raw\xc3', 'raw\ufffd'.encode(), b'a.out', b'override']
                    for choice in choices:
                        (root/os.fsdecode(choice)).write_bytes(b'preserve')
                    extra = ['-o', 'override'] if override else []
                    p = run(extra, str(root/'cache'))
                    assert p.returncode == 0, p.stderr
                    out = root/os.fsdecode(expected)
                    retained = out.read_bytes()
                    assert subprocess.run([out]).returncode == 7
                    for choice in choices:
                        if choice != expected:
                            assert (root/os.fsdecode(choice)).read_bytes() == b'preserve', (lld, explicit, name, choice)
                    p = run(extra)
                    assert p.returncode == 0, p.stderr
                    assert out.read_bytes() == retained, (lld, explicit, name)
                    checks += 1
            # A script edit above the former boundary must invalidate retained state.
            for value in [7, 8, 7]:
                data = b'INPUT(entry.o)\n'+layout+b'state = '+str(value).encode()+b'; /*'+b'x'*1048576+b'*/'
                (root/'case.ld').write_bytes(data)
                p = run(['-o', 'large'], str(root/'large-cache'))
                assert p.returncode == 0, p.stderr
                retained = (root/'large').read_bytes()
                p = run(['-o', 'large'])
                assert p.returncode == 0, p.stderr
                assert (root/'large').read_bytes() == retained
                checks += 1

    # Compare destination identity independently of the linker's ELF layout.
    # Every candidate route reuses the same script, output and cache paths
    # across a byte-name edit, a failed edit and restoration.
    reference_root = root/'reference'
    reference_root.mkdir()
    (reference_root/'entry.o').write_bytes((root/'entry.o').read_bytes())
    names = [b'first\xff', b'second\xc3', 'first\ufffd'.encode(),
             'second\ufffd'.encode(), b'a.out', b'override']

    def destination(directory, name):
        return directory/os.fsdecode(name)

    def seed(directory):
        for name in names:
            destination(directory, name).write_bytes(b'preserve')

    def execute(argv, directory, cache='off'):
        return subprocess.run(list(map(str, argv)), cwd=directory,
                              env=dict(os.environ, BALD_CACHE=cache),
                              capture_output=True, timeout=30)

    for lld in [False, True]:
        reference = reference_lld('ld.lld') if lld else 'ld'
        candidate = [binary, *(['-flavor', 'gnu'] if lld else []),
                     '--no-fork', '--threads=1', '--incremental']
        for explicit in [False, True]:
            for kind in ['multiple', 'preceding', 'input-before', 'input-after',
                         'include-before', 'include-after']:
                for override in [False, True]:
                    if kind == 'preceding' and not lld:
                        continue  # GNU rejects this nested INPUT script grammar.
                    cache = str(root/f'cache-{lld}-{explicit}-{kind}-{override}')
                    for reverse in [False, True, False]:
                        first, second = (names[1], names[0]) if reverse else names[:2]
                        outer_output = b'OUTPUT("'+first+b'")\n'
                        inner_output = b'OUTPUT("'+second+b'")\n'
                        if kind == 'preceding':
                            scripts = {'first.ld': b'INPUT(inner.ld)\n',
                                       'inner.ld': inner_output+b'INPUT(entry.o)\n'+layout,
                                       'later.ld': outer_output}
                            route = (['-T', 'first.ld'] if explicit else ['first.ld']) + ['-T', 'later.ld']
                        elif kind == 'multiple':
                            scripts = {'first.ld': outer_output,
                                       'inner.ld': inner_output+b'INPUT(entry.o)\n'+layout}
                            route = ['-T', 'first.ld', '-T', 'inner.ld'] if explicit else ['first.ld', 'inner.ld']
                        else:
                            command = b'INPUT(inner.ld)\n' if kind.startswith('input') else b'INCLUDE inner.ld\n'
                            body = command+outer_output if kind.endswith('before') else outer_output+command
                            scripts = {'first.ld': body+layout,
                                       'inner.ld': inner_output+b'INPUT(entry.o)\n'}
                            route = ['-T', 'first.ld'] if explicit else ['first.ld']
                        extra = ['-o', 'override'] if override else []
                        for directory in [root, reference_root]:
                            for name, contents in scripts.items():
                                (directory/name).write_bytes(contents)
                            seed(directory)
                        ref = execute([reference, *route, *extra], reference_root)
                        assert ref.returncode == 0, (lld, explicit, kind, ref.stderr)
                        changed = [name for name in names if destination(reference_root, name).read_bytes() != b'preserve']
                        assert len(changed) == 1, (lld, explicit, kind, changed)
                        expected = changed[0]
                        assert subprocess.run([destination(reference_root, expected)]).returncode == 7
                        label = (lld, explicit, kind, override, reverse)
                        p = execute([*candidate, *route, *extra], root, cache)
                        assert p.returncode == 0, (label, p.stderr)
                        out = destination(root, expected)
                        assert out.read_bytes() != b'preserve', (label, 'wrong output destination', expected)
                        retained = out.read_bytes()
                        assert subprocess.run([out]).returncode == 7, label
                        for name in names:
                            if name != expected:
                                assert destination(root, name).read_bytes() == b'preserve', (label, 'overwritten decoy', name)
                        p = execute([*candidate, *route, *extra], root)
                        assert p.returncode == 0, (label, p.stderr)
                        assert out.read_bytes() == retained, (label, 'retained/fresh mismatch')
                        # Compare failed-output cleanup with the reference for
                        # every destination, including cached executables.
                        before = {name: destination(root, name).read_bytes() for name in names}
                        bad = scripts['inner.ld']+b'INPUT(\n'
                        for directory in [root, reference_root]:
                            (directory/'inner.ld').write_bytes(bad)
                        ref = execute([reference, *route, *extra], reference_root)
                        assert ref.returncode != 0, (label, 'reference accepted malformed script')
                        p = execute([*candidate, *route, *extra], root, cache)
                        assert p.returncode != 0, (label, 'candidate accepted malformed script')
                        assert len(p.stderr) < 4096, (label, 'unbounded diagnostic')
                        for name, contents in before.items():
                            candidate_path = destination(root, name)
                            # GNU may remove an output on failure; parser stages
                            # differ, so compare bytes for every surviving path.
                            if candidate_path.exists() or lld:
                                assert candidate_path.read_bytes() == contents, (label, 'failed edit overwrote output', name)
                        (root/'inner.ld').write_bytes(scripts['inner.ld'])
                        p = execute([*candidate, *route, *extra], root, cache)
                        assert p.returncode == 0, (label, p.stderr)
                        assert out.read_bytes() == retained, (label, 'restoration mismatch')
                        checks += 1
print(f'{checks} script boundary/output cases passed (including retained/fresh pairs)')
