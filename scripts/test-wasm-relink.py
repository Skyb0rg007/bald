#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Seeded differential checks for WebAssembly relinks.

Each case links generated C objects once with a relink cache, then edits
them a few times (constants, data, and under --incremental the size of
function bodies) and relinks. Whatever the relink did — leave the output
alone, patch it, or link in full — the output must equal a scratch link of
the same inputs with the cache off, byte for byte. Patched wasm32 programs
also run under Node when it is available.

    uv run --managed-python --script scripts/test-wasm-relink.py target/ci-test/bald --seeds 8
"""
import argparse
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time

# Each is drawn independently, so combinations come up as often as the
# flags themselves.
LINK_FLAGS = [['--incremental'], ['--emit-relocs'], ['--no-gc-sections'], ['--export-dynamic'],
              ['--export-all'], ['--strip-debug'], ['--build-id=0x1234'], ['--no-merge-data-segments']]
MODES = {
    'static': ([], []),
    'pie': (['-fPIC'], ['--experimental-pic', '-pie']),
    'shared': (['-fPIC'], ['--experimental-pic', '--shared']),
    'threads': (['-matomics', '-mbulk-memory', '-pthread'],
                ['--shared-memory', '--import-memory', '--max-memory=1048576']),
}


def source(seed, index, count, constants, steps, tls):
    """One object: data, a string, BSS or TLS state, and three functions that
    call across objects. `steps` sets each function's size without adding
    relocations."""
    rng = random.Random(seed)
    lines = [f'int f{j}_{k}(int);' for j in range(count) for k in range(3)]
    lines.append(f'int g{index}[4] = {{{",".join(map(str, constants[:4]))}}};')
    lines.append(f'const char s{index}[] = "s{constants[4]:06d}";')
    lines.append(f'{"_Thread_local" if tls else "static"} int counter{index};')
    for k in range(3):
        value = constants[5 + k]
        lines += [f'__attribute__((noinline)) int f{index}_{k}(int x) {{',
                  f'  if (x <= 0) return {value} + s{index}[2] + g{index}[x & 3];',
                  f'  int a = x; counter{index} += {value % 9};']
        lines += [f'  a = (a * {3 + m}) ^ (a >> {1 + m});' for m in range(steps[k])]
        lines += [f'  return f{rng.randrange(count)}_{rng.randrange(3)}(x - 1) ^ ({value} * a) ^ counter{index};',
                  '}']
    if index == 0:
        lines.append('__attribute__((export_name("run"))) int run(void) { return f0_0(7); }')
    return '\n'.join(lines) + '\n'


class Case:
    def __init__(self, args, rng, directory):
        self.args, self.rng, self.dir = args, rng, directory
        self.count = rng.randrange(2, 5)
        self.width = rng.choice(['wasm32', 'wasm32', 'wasm64'])
        self.mode = rng.choice(list(MODES))
        mode_cflags, mode_lflags = MODES[self.mode]
        self.cflags = [f'--target={self.width}', rng.choice(['-O0', '-O1', '-O2', '-Os'])]
        self.cflags += rng.choice([[], ['-g'], ['-ffunction-sections', '-fdata-sections']]) + mode_cflags
        self.lflags = [flag for flags in LINK_FLAGS if rng.random() < 0.3 for flag in flags] + mode_lflags
        if self.width == 'wasm64':
            self.lflags.append('-mwasm64')
        self.seeds = [rng.random() for _ in range(self.count)]
        self.constants = [[rng.randrange(1, 999) for _ in range(8)] for _ in range(self.count)]
        self.steps = [[rng.randrange(4) for _ in range(3)] for _ in range(self.count)]
        for index in range(self.count):
            self.compile(index)
        objects = [str(self.object(i)) for i in range(self.count)]
        self.shape = rng.choice(['loose', 'archive', 'whole', 'lazy', 'twice'])
        if self.shape in ('archive', 'whole') and self.count > 2:
            self.archive = True
            self.pack()
            library = str(directory / 'lib.a')
            tail = [library] if self.shape == 'archive' else ['--whole-archive', library, '--no-whole-archive']
            self.inputs = objects[:2] + tail
        elif self.shape == 'lazy' and self.count > 2:
            self.archive = False
            self.inputs = objects[:2] + ['--start-lib', *objects[2:], '--end-lib']
        elif self.shape == 'twice':
            self.archive = False
            self.inputs = objects + [objects[-1]]
            self.lflags.append('--allow-multiple-definition')
        else:
            self.archive = False
            self.inputs = objects

    def object(self, index):
        return self.dir / f'f{index}.o'

    def compile(self, index):
        path = self.dir / f'f{index}.c'
        path.write_text(source(self.seeds[index], index, self.count, self.constants[index],
                               self.steps[index], self.mode == 'threads'))
        subprocess.run([self.args.clang, *self.cflags, '-c', path, '-o', self.object(index)], check=True)

    def pack(self):
        members = [self.object(i) for i in range(2, self.count)]
        subprocess.run([self.args.ar, 'rc', self.dir / 'lib.a', *members], check=True)

    def link(self, output, cache):
        # Rows without --incremental cover full links' relinks.
        env = {**os.environ, 'BALD_CACHE': str(cache), 'BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL': '0'}
        command = [self.args.linker, '-flavor', 'wasm', '--stats', '--no-entry', *self.lflags, '-o', output, *self.inputs]
        done = subprocess.run(command, capture_output=True, text=True, env=env)
        if done.returncode:
            sys.exit(f'link failed in {self.dir}: {" ".join(map(str, command))}\n{done.stderr}')
        if 'patch-link' in done.stderr:
            return 'patch'
        return 'null' if 'null-link' in done.stderr else 'full'

    def edit(self):
        for _ in range(self.rng.randrange(1, 3)):
            index = self.rng.randrange(self.count)
            if self.rng.random() < 0.4:
                k = self.rng.randrange(3)
                self.steps[index][k] = max(0, min(5, self.steps[index][k] + self.rng.choice([-1, 1])))
            else:
                k = self.rng.randrange(8)
                old = self.constants[index][k]
                self.constants[index][k] = self.rng.choice([old + 1, old ^ 1, self.rng.randrange(1, 999),
                                                            self.rng.randrange(1000, 100000)])
            self.compile(index)
        if self.archive:
            self.pack()


def run(node, path):
    script = ("const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));"
              "console.log(new WebAssembly.Instance(m, {env: {}}).exports.run())")
    done = subprocess.run([node, '-e', script, path], capture_output=True, text=True)
    return done.returncode, done.stdout.strip()


def remove(directory):
    # Bald's forked worker may still be writing the relink cache after the
    # linking process exits.
    for _ in range(100):
        try:
            return shutil.rmtree(directory)
        except OSError:
            time.sleep(0.1)
    shutil.rmtree(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('linker', type=Path, help='bald (run as -flavor wasm)')
    parser.add_argument('--seeds', type=int, default=8)
    parser.add_argument('--first-seed', type=int, default=1)
    parser.add_argument('--cases', type=int, default=6, help='cases per seed')
    parser.add_argument('--clang', default=os.environ.get('CLANG', 'clang'))
    parser.add_argument('--ar', default=os.environ.get('LLVM_AR', 'llvm-ar'))
    parser.add_argument('--node', default=os.environ.get('NODE', shutil.which('node')))
    parser.add_argument('--directory', type=Path, help='keep each case here instead of a temporary directory')
    args = parser.parse_args()
    args.linker = args.linker.resolve()
    verdicts, failures = {}, []
    for seed in range(args.first_seed, args.first_seed + args.seeds):
        rng = random.Random(seed)
        for number in range(args.cases):
            if args.directory:
                directory = args.directory / f'{seed}-{number}'
                shutil.rmtree(directory, ignore_errors=True)
                directory.mkdir(parents=True)
            else:
                directory = Path(tempfile.mkdtemp(prefix='bald-wasm-relink-'))
            case = Case(args, rng, directory)
            (directory / 'scratch').mkdir()
            case.link(directory / 'out.wasm', directory / 'out.cache')
            for _ in range(4):
                case.edit()
                verdict = case.link(directory / 'out.wasm', directory / 'out.cache')
                verdicts[verdict] = verdicts.get(verdict, 0) + 1
                case.link(directory / 'scratch' / 'out.wasm', 0)
                if (directory / 'out.wasm').read_bytes() != (directory / 'scratch' / 'out.wasm').read_bytes():
                    failures.append(f'seed {seed} case {number}: {verdict} relink differs from a scratch link '
                                    f'({case.mode}, {case.shape}, {" ".join(case.cflags + case.lflags)}) in {directory}')
                    break
                if verdict == 'patch' and args.node and case.width == 'wasm32' and case.mode == 'static':
                    status, result = run(args.node, directory / 'out.wasm')
                    if status:
                        failures.append(f'seed {seed} case {number}: patched output does not run in {directory}')
                        break
            else:
                if not args.directory:
                    remove(directory)
    print(' '.join(f'{verdict}={count}' for verdict, count in sorted(verdicts.items())))
    if failures:
        sys.exit('\n'.join(failures))
    if not verdicts.get('patch'):
        sys.exit('no relink was patched: the check exercised nothing')


if __name__ == '__main__':
    main()
