#!/usr/bin/env python3
"""Full CLI F277-R2/R3/R4 checks against pinned LLD; no build side effects."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
from reference_lld import reference_lld


def run(argv, cwd):
    return subprocess.run([os.fsencode(x) for x in argv], cwd=cwd, capture_output=True, timeout=90)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    options = parser.parse_args()
    count = 0
    with tempfile.TemporaryDirectory(prefix='bald-remap-completion-') as temporary:
        work = Path(temporary)
        candidate = work / 'ld.lld'
        candidate.symlink_to(options.binary.resolve())
        reference = reference_lld('ld.lld')
        for value in [7, 11, 22]:
            source = work / f'{value}.s'
            source.write_text(f'.globl _start\n_start: mov ${value},%edi; mov $60,%eax; syscall\n')
            assert run(['clang', '-c', source, '-o', work / f'{value}.o'], work).returncode == 0
        original = work / 'logical.o'
        mapping = work / 'map'

        def links(args, expected=11, valid=True):
            nonlocal count
            for tool, name in [(reference, 'reference'), (candidate, 'candidate')]:
                output = work / f'{name}.out'
                if not valid:
                    output.unlink(missing_ok=True)
                linked = run([tool, *args, '-o', output], work)
                assert (linked.returncode == 0) == valid, (args, linked.stderr)
                if valid:
                    assert run([output], work).returncode == expected, args
                else:
                    assert not output.exists(), args
                count += 1

        for raw in [b'plain.o', 'unicode-λ.o'.encode(), b'raw\xff.o', b'raw\xc3.o']:
            target = os.fsdecode(raw)
            Path(work / target).write_bytes((work / '11.o').read_bytes())
            for exists in [False, True]:
                original.unlink(missing_ok=True)
                if exists:
                    original.write_bytes((work / '7.o').read_bytes())
                for absolute in [False, True]:
                    name = str(original) if absolute else 'logical.o'
                    replacement = os.fsencode(work / target) if absolute else raw
                    for wildcard in [False, True]:
                        pattern = os.fsencode(name) if not wildcard else b'*logical.o'
                        mapping.write_bytes(b' # ignored \xff\nunused\xff=unused.o\n' + pattern + b'=' + replacement + b'\n')
                        for emulation in [[], ['-m', 'elf_x86_64']]:
                            args = ['--remap-inputs-file=' + str(mapping), *emulation, name]
                            links(args)
                            # Reuse output/cache after a remap-file edit selects new bytes.
                            mapping.write_bytes(pattern + b'=22.o\n')
                            links(args, 22)
                            mapping.write_bytes(pattern + b'=' + replacement + b'\n')
        for exists in [False, True]:
            original.unlink(missing_ok=True)
            if exists:
                original.write_bytes((work / '7.o').read_bytes())
            for emulation in [[], ['-m', 'elf_x86_64']]:
                links(['--remap-inputs=logical.o=11.o', *emulation, 'logical.o'])
        # Contradictory existing object magic must not dictate the backend.
        original.write_bytes(b'\xcf\xfa\xed\xfe' + bytes(64))
        links(['--remap-inputs=logical.o=11.o', 'logical.o'])
        for rule in ['a=b=c', 'a==b', 'a=b=', '=a=b', 'a', 'a=']:
            for file_route in [False, True]:
                mapping.write_text(rule + '\n')
                arg = '--remap-inputs-file=' + str(mapping) if file_route else '--remap-inputs=' + rule
                links([arg, '11.o'], valid=False)
        links(['--remap-inputs==unused.o', '11.o'])
        # Native remapped archive parents, including raw bytes, own thin members.
        for directory in [b'archives', b'archives\xff', b'archives\xc3']:
            archive_dir = work / os.fsdecode(directory)
            archive_dir.mkdir()
            (archive_dir / 'member.o').write_bytes((work / '11.o').read_bytes())
            for thin in [False, True]:
                archive = archive_dir / ('thin.a' if thin else 'normal.a')
                assert run(['ar', 'crsT' if thin else 'crs', archive.name, 'member.o'], archive_dir).returncode == 0
                (work / 'old.a').write_bytes(b'wrong original format')
                mapping.write_bytes(b'old.a=' + os.fsencode(archive) + b'\n')
                for _ in range(2):
                    links(['--remap-inputs-file=' + str(mapping), 'old.a', '-e', '_start'])
                for value in [22, 11]:
                    (archive_dir / 'member.o').write_bytes((work / f'{value}.o').read_bytes())
                    if not thin:
                        assert run(['ar', 'crs', archive.name, 'member.o'], archive_dir).returncode == 0
                    links(['--remap-inputs-file=' + str(mapping), 'old.a', '-e', '_start'], value)
                # LLVM does not independently remap external thin members.
                if thin:
                    mapping.write_bytes(b'old.a=' + os.fsencode(archive) + b'\n*member.o=22.o\n')
                    links(['--remap-inputs-file=' + str(mapping), 'old.a', '-e', '_start'], 11)
        # Escaped literal and wildcard rules retain the existing matcher grammar.
        (work / 'literal*.o').write_bytes((work / '7.o').read_bytes())
        links([r'--remap-inputs=literal\*.o=11.o', 'literal*.o'])
    print(f'{count} full reference/candidate links passed, including native runtime and edited outputs')


if __name__ == '__main__':
    main()
