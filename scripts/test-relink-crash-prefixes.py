#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Bounded process-crash check for small ELF and PE relinks on Linux/x86-64.

For each byte prefix of the cache's positional writes, stop the real linker
and restart with either of two input versions. Compare every output of the
recovery and a subsequent edit with an uncached link. The uninstrumented
recovery uses the ordinary cache loader, validation, and full-link fallback.

The fault model preserves earlier writes in order (including output and side
files) and a prefix of the interrupted cache write. It covers single-writer
file-backed commits, not writable mappings, sector reordering or power loss.
"""
import argparse
from collections import Counter
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from bench_env import controlled_environment


def verdict(log):
    return next((v for v in ('patch', 'null') if f'{v}-link:' in log), 'full')


def inputs(work, pe):
    objects = []
    for value in (42, 43):
        if pe:
            source = work / 'entry.c'
            source.write_text(f'int entry(void) {{ return {value}; }}\n')
            cmd = ['clang', '--target=x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0', '-c', 'entry.c']
        else:
            source = work / 'entry.s'
            source.write_text(f'.globl _start\n_start: mov ${value}, %eax\nret\n')
            cmd = ['cc', '-c', 'entry.s']
        subprocess.run([*cmd, '-o', 'input.o'], cwd=work, check=True)
        objects.append((work / 'input.o').read_bytes())
    return objects


def check(binary, root, route):
    work = root / 'link'
    work.mkdir()
    pe = route == 'pe-patch'
    args = ([binary, '/incremental', '/entry:entry', '/subsystem:console', '/nodefaultlib',
             '/debug:full', '/timestamp:0', '/out:out.exe', '/pdb:out.pdb'] if pe else
            [root / 'ld.bfd', '-o', 'out'])
    args += ['--no-fork', '--stats', 'input.o']
    outputs = ['out.exe', 'out.pdb'] if pe else ['out']
    objects = inputs(work, pe)
    cache = str(work / 'cache')
    env = {**controlled_environment(), 'BALD_CACHE': cache, 'BALD_THREADS': '1'}

    def reset():
        # Identical paths across histories keep the PE debug directory reproducible.
        shutil.rmtree(work)
        work.mkdir()

    def install(version, stamp):
        obj = work / 'input.o'
        obj.write_bytes(objects[version])
        os.utime(obj, (1600000000 + stamp, 1600000000 + stamp))

    def link(extra=None, expected=0):
        result = subprocess.run(args, cwd=work, env={**env, **(extra or {})}, capture_output=True, timeout=30)
        log = result.stderr.decode(errors='replace')
        if result.returncode != expected:
            raise AssertionError(f'exit {result.returncode}, expected {expected}\n{log}')
        return log

    def image():
        return tuple((work / name).read_bytes() for name in outputs)

    oracle = []
    for version in (0, 1):
        reset()
        install(version, version)
        if verdict(link({'BALD_CACHE': '0'})) != 'full':
            raise AssertionError('the clean reference unexpectedly took a fast path')
        oracle.append(image())
    for name, old, new in zip(outputs, *oracle, strict=True):
        if old == new:
            raise AssertionError(f'the fixture edit did not change the clean {name}')

    changed = 0 if route == 'elf-null' else 1

    def start():
        reset()
        install(0, 0)
        if verdict(link()) != 'full' or image() != oracle[0]:
            raise AssertionError('fresh baseline differs from the uncached link')
        install(changed, 1)

    def interrupt(step, prefix):
        log = link({'LD_PRELOAD': str(root / 'prefix.so'), 'CRASH_TEST_CACHE': cache,
                    'CRASH_TEST_WRITE': str(step), 'CRASH_TEST_PREFIX': str(prefix)}, 86 if step >= 0 else 0)
        writes = [(int(at), int(size)) for at, size in re.findall(r'^cache-write (\d+) (\d+)$', log, re.M)]
        return writes, verdict(log)

    start()
    writes, kind = interrupt(-1, 0)
    if len(writes) < 2 or kind != route.split('-')[1] or image() != oracle[changed]:
        raise AssertionError(f'{route}: uninterrupted control failed ({kind}, {writes})')

    if verdict(link()) != 'null' or image() != oracle[changed]:
        raise AssertionError(f'{route}: complete commit did not yield reusable, correct outputs')

    counts = Counter()
    cuts = 0
    for step, (_, length) in enumerate(writes):
        # Side outputs may change between the end of one write and the start of the next.
        for prefix in range(length + 1):
            cuts += 1
            for retry in (changed, 1 - changed):
                start()
                seen, _ = interrupt(step, prefix)
                if seen != writes[:step + 1]:
                    raise AssertionError(f'{route}: write sequence changed at write {step}, byte {prefix}: {seen}')
                if retry != changed:
                    install(retry, 0 if retry == 0 else 2)
                for generation in (retry, 1 - retry):
                    if generation != retry:
                        install(generation, 3)
                    recovered = verdict(link())
                    for name, actual, clean in zip(outputs, image(), oracle[generation], strict=True):
                        if actual != clean:
                            raise AssertionError(f'{route}: {recovered} produced stale {name} after '
                                                 f'write {step} at offset {writes[step][0]}, prefix {prefix}/{length}, '
                                                 f'retry {retry}, input {generation}')
                    counts[recovered] += 1
    shutil.rmtree(work)
    print(f'{route}: {len(writes)} writes, {cuts} byte cuts, {dict(counts)} recovery links', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path, help='path to a dynamically linked bald executable')
    args = parser.parse_args()
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        parser.error('this pwrite64 fault injector requires Linux/x86-64')
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='bald-crash-') as tmp:
        root = Path(tmp)
        (root / 'ld.bfd').symlink_to(binary)
        source = Path(__file__).resolve().parent / 'fixtures/cache-write-prefix.c'
        subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-O2', '-shared', '-fPIC', source,
                        '-o', root / 'prefix.so'], check=True)
        for route in ('elf-patch', 'elf-null', 'pe-patch'):
            check(binary, root, route)


if __name__ == '__main__':
    main()
