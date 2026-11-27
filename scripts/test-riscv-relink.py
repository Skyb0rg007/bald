#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Seeded differential checks for riscv64 relinks.

Each case links generated C objects once, then edits constants in them and
relinks. Whatever the relink did — leave the output alone, patch it, or
link in full — the output must equal a scratch link of the same inputs with
the cache off, byte for byte. The objects exercise every relaxation the
patch path keeps windows for: calls, gp- and tp-relative accesses, and
ALIGN padding; patches into relaxed sections follow recorded deletions.

An `--incremental` re-placing patch moves changed code into the image's
patch segments, a layout no scratch link has, and later relinks keep it.
Such a case is counted and ends there; the generated objects cannot run,
so re-place is checked by `fuzz-incremental-lua.py --cross riscv64`, which
runs every output under qemu.

    uv run --managed-python --script scripts/test-riscv-relink.py target/ci-test/bald --seeds 8
"""
import argparse
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile

# Startup code's reference to __global_pointer$, without which the link
# defines no gp and relaxes nothing to it.
GP = ('.globl gpinit\ngpinit:\n.option push\n.option norelax\n'
      ' lla gp, __global_pointer$\n.option pop\n ret\n')
LINK_FLAGS = [['--incremental'], ['--no-relax'], ['--gc-sections'], ['--emit-relocs'], ['--build-id']]
MODES = {
    'exe': (['-fno-pic', '-ftls-model=local-exec'], ['-e', 'f0_0']),
    'pie': (['-fPIE', '-ftls-model=initial-exec'], ['-pie', '-e', 'f0_0']),
    'shared': (['-fPIC'], ['-shared']),
}


def source(seed, index, count, constants):
    """One object: globals, thread-locals and a string reached from three
    functions that call across objects, some with ALIGN padding."""
    rng = random.Random(seed)
    lines = [f'extern int g{j};' for j in range(count)] + [f'extern __thread int t{j};' for j in range(count)]
    lines += [f'int f{j}_{k}(int);' for j in range(count) for k in range(3)]
    lines += [f'int g{index} = {constants[0]};', f'__thread int t{index} = {constants[1]};',
              f'static const char s{index}[] = "str{constants[2]:06d}";']
    for k in range(3):
        value = constants[3 + k]
        lines += [f'int f{index}_{k}(int x) {{', f'  if (x <= 0) return {value} + s{index}[3];']
        if rng.random() < 0.5:
            lines.append(f'  x -= {value % 7 + 1};')
        lines.append(f'  int y = f{rng.randrange(count)}_{rng.randrange(3)}(x - 1)'
                     f' + g{rng.randrange(count)} + t{rng.randrange(count)};')
        if rng.random() < 0.4:
            lines.append('  __asm__ volatile(".balign 16");')
        lines += [f'  return y ^ {value};', '}']
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('linker', type=Path, help='bald')
    parser.add_argument('--seeds', type=int, default=8)
    parser.add_argument('--first-seed', type=int, default=1)
    parser.add_argument('--cases', type=int, default=6, help='cases per seed')
    parser.add_argument('--clang', default=os.environ.get('CLANG', 'clang'))
    args = parser.parse_args()
    linker = args.linker.resolve()
    verdicts, failures = {}, []
    for seed in range(args.first_seed, args.first_seed + args.seeds):
        rng = random.Random(seed)
        for number in range(args.cases):
            directory = Path(tempfile.mkdtemp(prefix='bald-riscv-relink-'))
            count = rng.randrange(2, 5)
            mode = rng.choice(list(MODES))
            mode_cflags, mode_lflags = MODES[mode]
            cflags = ['--target=riscv64-linux-gnu', rng.choice(['-O1', '-O2', '-Os']),
                      rng.choice(['-mcmodel=medlow', '-mcmodel=medany']), *mode_cflags]
            cflags += rng.choice([[], ['-ffunction-sections', '-fdata-sections']])
            cflags += rng.choice([[], ['-mno-relax']]) + rng.choice([[], ['-g']])
            lflags = [flag for flags in LINK_FLAGS if rng.random() < 0.3 for flag in flags] + mode_lflags
            seeds = [rng.random() for _ in range(count)]
            constants = [[rng.randrange(1, 1000) for _ in range(6)] for _ in range(count)]

            def compile(name, text, flags):
                path = directory / name
                path.write_text(text)
                subprocess.run([args.clang, *flags, '-c', path, '-o', path.with_suffix('.o')], check=True)
                return str(path.with_suffix('.o'))

            def link(output, cache):
                # Rows without --incremental cover full links' relinks.
                env = {**os.environ, 'BALD_CACHE': str(cache), 'BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL': '0'}
                command = [linker, '--no-fork', '--stats', *lflags, '-o', output, *objects]
                done = subprocess.run(command, capture_output=True, text=True, env=env)
                if done.returncode:
                    sys.exit(f'link failed in {directory}: {" ".join(map(str, command))}\n{done.stderr}')
                if 'replace-link' in done.stderr:
                    return 'replace'
                if 'patch-link' in done.stderr:
                    return 'patch'
                return 'null' if 'null-link' in done.stderr else 'full'

            objects = [compile(f'f{i}.c', source(seeds[i], i, count, constants[i]), cflags) for i in range(count)]
            if mode == 'exe':
                objects.append(compile('gp.s', GP, ['--target=riscv64-linux-gnu']))
            (directory / 'scratch').mkdir()
            link(directory / 'out', directory / 'out.cache')
            for _ in range(4):
                for _ in range(rng.randrange(1, 3)):
                    index = rng.randrange(count)
                    k = rng.randrange(6)
                    old = constants[index][k]
                    constants[index][k] = rng.choice([old + 1, old ^ 1, rng.randrange(1, 1000),
                                                      rng.randrange(2000, 200000)])
                    compile(f'f{index}.c', source(seeds[index], index, count, constants[index]), cflags)
                verdict = link(directory / 'out', directory / 'out.cache')
                verdicts[verdict] = verdicts.get(verdict, 0) + 1
                if verdict == 'replace':
                    shutil.rmtree(directory)
                    break
                link(directory / 'scratch' / 'out', 0)
                if (directory / 'out').read_bytes() != (directory / 'scratch' / 'out').read_bytes():
                    failures.append(f'seed {seed} case {number}: {verdict} relink differs from a scratch link '
                                    f'({mode}, {" ".join(cflags + lflags)}) in {directory}')
                    break
            else:
                shutil.rmtree(directory)
    print(' '.join(f'{verdict}={count}' for verdict, count in sorted(verdicts.items())))
    if failures:
        sys.exit('\n'.join(failures))
    if not verdicts.get('patch'):
        sys.exit('no relink was patched: the check exercised nothing')


if __name__ == '__main__':
    main()
