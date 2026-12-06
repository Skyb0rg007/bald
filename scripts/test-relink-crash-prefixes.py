#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Bounded process-crash check for small ELF and PE relinks on Linux/x86-64.

For each byte prefix of the cache's positional writes, stop the real linker
and restart with either of two input versions. Compare every output of the
recovery and a subsequent edit with an uncached link. The uninstrumented
recovery uses the ordinary cache loader, validation, and full-link fallback.

With --mapped, use a mapped-crash-test build to check the 63/64-file ELF
crossover. Exercise every byte prefix of selected mapped stores. The model
preserves earlier writes in order (including output and side files) and a
prefix of the interrupted store. It models process exit rather than power loss.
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


def inputs(work, names, pe):
    objects = [[], []]
    for i, name in enumerate(names):
        for version in (0, 1):
            value = 42 + 2 * i + version
            if pe:
                (work / 'entry.c').write_text(f'int entry(void) {{ return {value}; }}\n')
                cmd = ['clang', '--target=x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0', '-c', 'entry.c']
            else:
                symbol = f'value{i}' if i else '_start'
                (work / 'entry.s').write_text(f'.globl {symbol}\n{symbol}: mov ${value}, %eax\nret\n')
                cmd = ['cc', '-c', 'entry.s']
            subprocess.run([*cmd, '-o', name], cwd=work, check=True)
            objects[version].append((work / name).read_bytes())
    return objects


def check(binary, root, route, files=1):
    work = root / 'link'
    work.mkdir()
    pe = route == 'pe-patch'
    names = ['input.o'] if files == 1 else [f'part{i}.o' for i in range(files)]
    args = ([binary, '/incremental', '/entry:entry', '/subsystem:console', '/nodefaultlib',
             '/debug:full', '/timestamp:0', '/out:out.exe', '/pdb:out.pdb'] if pe else
            [root / 'ld.bfd', '-o', 'out'])
    args += ['--no-fork', '--stats', *names]
    outputs = ['out.exe', 'out.pdb'] if pe else ['out']
    objects = inputs(work, names, pe)
    cache = str(work / 'cache')
    env = {**controlled_environment(), 'BALD_CACHE': cache, 'BALD_THREADS': '1'}

    def reset():
        # Identical paths across histories keep the PE debug directory reproducible.
        shutil.rmtree(work)
        work.mkdir()

    def install(version, stamp):
        for name, data in zip(names, objects[version], strict=True):
            obj = work / name
            obj.write_bytes(data)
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
        expected = 86 if step >= 0 else 0
        if files == 64:
            selector = f'{step}:{prefix}' if step >= 0 else 'trace'
            log = link({'BALD_INTERNAL_TEST_MAPPED_COMMIT': selector}, expected)
            stores = [(kind, int(at), int(size)) for kind, at, size in
                      re.findall(r'^mapped-store (field|checksum|identity) (\d+) (\d+)$', log, re.M)]
        else:
            log = link({'LD_PRELOAD': str(root / 'prefix.so'), 'CRASH_TEST_CACHE': cache,
                        'CRASH_TEST_WRITE': str(step), 'CRASH_TEST_PREFIX': str(prefix)}, expected)
            stores = [('pwrite', int(at), int(size)) for at, size in re.findall(r'^cache-write (\d+) (\d+)$', log, re.M)]
        return stores, log

    start()
    writes, log = interrupt(-1, 0)
    kind = verdict(log)
    if len(writes) < max(files, 2) or kind != route.split('-')[1] or image() != oracle[changed]:
        raise AssertionError(f'{route}/{files}: uninterrupted control failed ({kind}, {writes})')
    if verdict(link()) != 'null' or image() != oracle[changed]:
        raise AssertionError(f'{route}: complete commit did not yield reusable, correct outputs')

    counts = Counter()
    cuts = 0
    if files == 63:
        # The interposer rejects any writable shared cache mapping.
        print(f'{route}/{files}: control passed ({len(writes)} positional writes)', flush=True)
        shutil.rmtree(work)
        return
    if files == 64:
        kinds = [kind for kind, _, _ in writes]
        if kinds.count('checksum') != 1 or kinds.count('identity') != 1 or kinds[-1] != 'identity':
            raise AssertionError(f'unexpected mapped publication order: {kinds}')
        checksum = kinds.index('checksum')
        fields = [i for i in range(checksum) if kinds[i] == 'field' and writes[i][2] == 8]
        if len(fields) < files:
            raise AssertionError('expected mapped fields for the whole batch')
        candidates = [int(i) for i in re.findall(r'^splittable-field (\d+)$', log, re.M) if int(i) in fields]
        if not candidates:
            raise AssertionError('no mapped input field changes on both sides of a byte cut')
        steps = [candidates[len(candidates) // 2], checksum, len(writes) - 1]
    else:
        steps = range(len(writes))
    for step in steps:
        store, offset, length = writes[step]
        mixed = False
        # Side outputs may change between the end of one write and the start of the next.
        for prefix in range(length + 1):
            cuts += 1
            for retry in (changed, 1 - changed):
                start()
                seen, log = interrupt(step, prefix)
                if seen != writes[:step + 1]:
                    raise AssertionError(f'{route}: write sequence changed at write {step}, byte {prefix}: {seen}')
                if files == 64:
                    cut = re.search(r'^mapped-cut \[([0-9a-f, ]+)\] \[([0-9a-f, ]+)\]$', log, re.M)
                    if cut is None:
                        raise AssertionError('missing interrupted store bytes')
                    old, new = (bytes.fromhex(group.replace(',', '')) for group in cut.groups())
                    torn = new[:prefix] + old[prefix:]
                    if len(torn) != length or Path(cache).read_bytes()[offset:offset + length] != torn:
                        raise AssertionError(f'mapped {store} at {offset} did not retain prefix {prefix}/{length}')
                    mixed |= torn != old and torn != new
                if retry != changed:
                    install(retry, 0 if retry == 0 else 2)
                for generation in (retry, 1 - retry):
                    if generation != retry:
                        install(generation, 3)
                    recovered = verdict(link())
                    for name, actual, clean in zip(outputs, image(), oracle[generation], strict=True):
                        if actual != clean:
                            raise AssertionError(f'{route}: {recovered} produced stale {name} after '
                                                 f'{store} {step} at offset {offset}, prefix {prefix}/{length}, '
                                                 f'retry {retry}, input {generation}')
                    counts[recovered] += 1
        if files == 64 and not mixed:
            raise AssertionError(f'no cut produced mixed old/new bytes in mapped {store} at offset {offset}')
    shutil.rmtree(work)
    print(f'{route}/{files}: {len(writes)} writes, {cuts} byte cuts, {dict(counts)} recovery links', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path, help='path to a dynamically linked bald executable')
    parser.add_argument('--mapped', action='store_true', help='check 63 and 64 ELF inputs with a mapped-crash-test build')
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
        if args.mapped:
            for files in (63, 64):
                check(binary, root, 'elf-patch', files)
        else:
            for route in ('elf-patch', 'elf-null', 'pe-patch'):
                check(binary, root, route)


if __name__ == '__main__':
    main()
