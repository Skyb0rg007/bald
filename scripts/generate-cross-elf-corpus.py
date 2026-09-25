#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Generate, compile, and capture a synthetic ELF link workload for one target.

    scripts/generate-cross-elf-corpus.py DIR --target riscv64 [--tus 400] [--funcs 60]

The workload exercises the paths that the maintained corpora rarely reach
on cross targets: cross-object calls at near and far distances (thunks and
RISC-V/LoongArch call relaxation), aligned functions (relaxation ALIGN
padding), small globals (GP relaxation), global-dynamic, local-dynamic and
initial-exec TLS, pointer tables (dynamic RELATIVE relocations), string
literals (mergeable sections), weak undefined references, common symbols,
and optionally IFUNCs, C++ exceptions, and `.text` padding that pushes
calls out of branch range. Objects are compiled with -ffunction-sections,
-fdata-sections and, unless --no-debug, -g.

Hosted targets link through the target compiler driver's own ld command
line (captured with -###), so crt files, libc and libgcc are the real ones,
and main prints a checksum that bench-cross-elf.py --verify compares
between linkers. --cc replaces the target's compiler, for example with
clang --target=... on a macOS host. --freestanding (automatic for targets without a hosted
toolchain) emits `-m EMULATION` command lines with local TLS runtime stubs;
those outputs are timed but not run.

DIR receives src/, obj/{pie,pic}/, links/{static,pie,shared,dyn}.args (one
argument per line, without the linker, -o or the output) and corpus.json.
The dyn link reads DIR/libbig.so (soname libbig.so), which
bench-cross-elf.py produces from the shared link before timing.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import shlex
import shutil
import subprocess
import sys

# name: compiler, C++ compiler, emulation, extra linker arguments, and for
# targets with a libc toolchain (hosted) the qemu binary and sysroot.
TARGETS = {
    'x86_64': dict(hosted=True, cc='gcc', cxx='g++', emulation='elf_x86_64'),
    'i386': dict(hosted=True, cc='gcc -m32', emulation='elf_i386'),
    'aarch64': dict(hosted=True, cc='aarch64-linux-gnu-gcc', cxx='aarch64-linux-gnu-g++',
                    emulation='aarch64linux', qemu='qemu-aarch64-static',
                    sysroot='/usr/aarch64-linux-gnu'),
    'aarch64_be': dict(cc='clang --target=aarch64_be-linux-gnu', emulation='aarch64linuxb'),
    'arm': dict(hosted=True, cc='arm-linux-gnueabihf-gcc', cxx='arm-linux-gnueabihf-g++',
                emulation='armelf_linux_eabi', qemu='qemu-arm-static',
                sysroot='/usr/arm-linux-gnueabihf', thumb_mix=['-marm']),
    'armeb': dict(cc='clang --target=armeb-linux-gnueabihf -march=armv7-a -mtp=cp15',
                  emulation='armelfb_linux_eabi', link=['--be8']),
    'riscv64': dict(hosted=True, cc='riscv64-linux-gnu-gcc', cxx='riscv64-linux-gnu-g++',
                    emulation='elf64lriscv', qemu='qemu-riscv64-static',
                    sysroot='/usr/riscv64-linux-gnu'),
    'riscv64be': dict(cc='riscv64-linux-gnu-gcc -mbig-endian', emulation='elf64briscv'),
    'riscv32': dict(cc='clang --target=riscv32-unknown-linux-gnu -march=rv32gc -mabi=ilp32d',
                    emulation='elf32lriscv'),
    'riscv32be': dict(cc='riscv64-linux-gnu-gcc -mbig-endian -march=rv32gc -mabi=ilp32d',
                      emulation='elf32briscv'),
    'loongarch64': dict(hosted=True, cc='loongarch64-linux-gnu-gcc-14', emulation='elf64loongarch',
                        qemu='qemu-loongarch64-static', sysroot='/usr/loongarch64-linux-gnu'),
    'loongarch32': dict(cc='clang --target=loongarch32-unknown-linux-gnu',
                        emulation='elf32loongarch'),
    'ppc64le': dict(hosted=True, cc='powerpc64le-linux-gnu-gcc', cxx='powerpc64le-linux-gnu-g++',
                    emulation='elf64lppc', qemu='qemu-ppc64le-static',
                    sysroot='/usr/powerpc64le-linux-gnu', qemu_cpu='power10'),
    'ppc64': dict(cc='powerpc64-linux-gnu-gcc', emulation='elf64ppc'),
    'ppc32': dict(cc='powerpc-linux-gnu-gcc', emulation='elf32ppclinux'),
    's390x': dict(hosted=True, cc='s390x-linux-gnu-gcc', cxx='s390x-linux-gnu-g++', emulation='elf64_s390',
                  qemu='qemu-s390x-static', sysroot='/usr/s390x-linux-gnu'),
    'sparc64': dict(cc='sparc64-linux-gnu-gcc', emulation='elf64_sparc'),
    'm68k': dict(cc='m68k-linux-gnu-gcc', emulation='m68kelf'),
    'sh4': dict(hosted=True, cc='sh4-linux-gnu-gcc', emulation='shlelf_linux',
                qemu='qemu-sh4-static', sysroot='/usr/sh4-linux-gnu'),
    'sh4eb': dict(cc='sh4-linux-gnu-gcc -mb -m4', emulation='shelf_linux'),
}
FREESTANDING_FLAGS = ['-ffreestanding', '-fno-builtin', '-fno-stack-protector']
# Freestanding programs carry the TLS runtime entry points the compilers call.
TLS_STUBS = ('void *__tls_get_addr(void *p) { return p; }\n'
             'long __tls_get_offset(long p) { return p; }\n'
             'void *__m68k_read_tp(void) { return 0; }\n')
CXX_CLASSES = 40


def tu_source(i: int, tus: int, funcs: int, *, ifunc: bool, pad: int) -> str:
    rnd = random.Random(i)
    near = [(i + 1 + j % 3) % tus for j in range(funcs)]
    far = [(i * 7919 + j * 104729 + tus // 2) % tus for j in range(funcs)]
    rand = [rnd.randrange(tus) for _ in range(funcs)]
    others = sorted({rnd.randrange(tus) for _ in range(4)} - {i}) or [(i + 1) % tus]
    out = []
    callees = set()
    for j in range(funcs):
        callees |= {(near[j], (j + 1) % funcs), (far[j], j * 13 % funcs), (rand[j], j * 7 % funcs)}
    out += [f'int f_{t}_{f}(int);' for t, f in sorted(callees)]
    out += [f'__thread int tls_{i} = {i};',
            f'static __thread int stls_{i}[2] = {{{i}, 1}};',
            f'__thread int ldtls_{i} __attribute__((tls_model("local-dynamic")));',
            f'__thread int ietls_{i} __attribute__((tls_model("initial-exec")));']
    out += [f'extern __thread int tls_{o};' for o in others]
    out += [f'static int sd_{i}[4] = {{{i}, {i + 1}, {i + 2}, {i + 3}}};',
            f'int g_{i}[16] = {{{i}}};',
            f'extern int g_{(i + 1) % tus}[16];',
            f'int com_{i} __attribute__((common));',
            f'extern int weakfn_{i}(int) __attribute__((weak));',
            'static const char *const strs[] = {' +
            ', '.join(f'"literal {i} {k} str"' for k in range(8)) + '};',
            f'int (*const tab_{i}[{min(funcs, 16)}])(int) = {{' +
            ', '.join(f'f_{near[j]}_{(j + 1) % funcs}' for j in range(min(funcs, 16))) + '};',
            f'int *dptr_{i}[3] = {{&sd_{i}[1], &g_{i}[2], &com_{i}}};']
    if ifunc:
        out += [f'static int impl_{i}(int x) {{ return x + {i}; }}',
                f'static void *resolve_{i}(void) {{ return (void *)impl_{i}; }}',
                f'int ifn_{i}(int) __attribute__((ifunc("resolve_{i}")));',
                f'int ifn_{(i + 7) % tus}(int);']
    if pad:
        out.append(f'__asm__(".section .text.pad_{i},\\"ax\\",%progbits\\n.space {pad}\\n.previous");')
    for j in range(funcs):
        align = ' __attribute__((aligned(64)))' if j % 17 == 0 else ''
        body = [f'int{align} f_{i}_{j}(int x) {{',
                f'  int r = sd_{i}[{j % 4}] + g_{i}[{j % 16}] + g_{(i + 1) % tus}[{j % 16}];',
                f'  r += tls_{i} + stls_{i}[{j % 2}]++ + ldtls_{i} + ietls_{i} + tls_{others[j % len(others)]};',
                f'  r += strs[{j % 8}][{j % 5}] + *dptr_{i}[{j % 3}];']
        if j % 16 == 0:
            body.append(f'  if (weakfn_{i}) r += weakfn_{i}(x);')
            body.append(f'  r += tab_{i}[{j % min(funcs, 16)}](-1);')
            if ifunc:
                body.append(f'  r += ifn_{(i + 7) % tus}(x);')
        body += ['  if (x > 0) {',
                 f'    r += f_{near[j]}_{(j + 1) % funcs}(x - 1);',
                 f'    r += f_{far[j]}_{j * 13 % funcs}(x - 1 - (x & 1));',
                 f'    r += f_{rand[j]}_{j * 7 % funcs}(x - 2);',
                 '  }',
                 f'  g_{i}[{j % 16}] ^= x;',
                 '  return r;',
                 '}']
        out += body
    return '\n'.join(out) + '\n'


def cxx_source(c: int) -> str:
    out = ['#include <map>', '#include <stdexcept>', '#include <string>', '#include <vector>',
           f'namespace n{c} {{',
           'template <class T> struct Box { T v; virtual ~Box() {} virtual T get() const { return v; } };']
    for j in range(CXX_CLASSES):
        out.append(f'struct S{j} : Box<int> {{ int get() const override {{ if (v < 0) '
                   f'throw std::runtime_error("neg {c} {j}"); return v * {j}; }} }};')
        out.append(f'int use{j}(int x) {{ std::vector<int> v(x & 7, x); std::map<int, std::string> m; '
                   f'm[x] = std::to_string(x); S{j} s; s.v = x - (x % {j + 3} == 0 ? 1000 : 0); '
                   'try { return s.get() + (int)v.size() + (int)m[x].size(); } '
                   'catch (const std::exception &) { return -1; } }')
    out.append('}')
    out.append(f'extern "C" int cx_{c}(int x) {{ int r = 0; ' +
               ' '.join(f'r += n{c}::use{j}(x);' for j in range(CXX_CLASSES)) + ' return r; }')
    return '\n'.join(out) + '\n'


def main_source(tus: int, cxx: int, hosted: bool) -> str:
    out = [f'int f_{i}_0(int);' for i in range(tus)]
    out += [f'int cx_{c}(int);' for c in range(cxx)]
    if hosted:
        out.append('#include <stdio.h>')
    out.append('int main(int argc, char **argv) { unsigned long s = 0; (void)argv;')
    out += [f'  s = s * 31 + (unsigned)f_{i}_0(argc + 1);' for i in range(0, tus, max(1, tus // 200))]
    out += [f'  s = s * 31 + (unsigned)cx_{c}(argc + {c});' for c in range(cxx)]
    if hosted:
        out.append('  printf("%lu\\n", s);')
    out.append('  return (int)(s & 1); }')
    if not hosted:
        out.append('void _start(void) { main(1, 0); for (;;) ; }')
        out.append(TLS_STUBS)
    return '\n'.join(out) + '\n'


def driver_link_arguments(text: str) -> list[str]:
    """Return the ld arguments from `cc -###` stderr, minus the LTO plugin and -o."""
    lines = [shlex.split(line) for line in text.splitlines() if line.startswith(' "') or line.startswith(' /')]
    command = next(tokens for tokens in reversed(lines)
                   if tokens and (tokens[0].endswith('collect2') or os.path.basename(tokens[0]).endswith('ld')))
    args, skip = [], False
    for token in command[1:]:
        if skip:
            skip = False
        elif token in ('-plugin', '-o'):
            skip = True
        elif not token.startswith(('-plugin-opt', '--sysroot')):
            args.append(token)
    return args


def run(command: list[str]) -> None:
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        sys.exit(f'{shlex.join(command)}\n{result.stderr[-4000:]}')


def generate(directory: Path, target: str, a: argparse.Namespace) -> dict:
    config = TARGETS[target]
    cc = a.cc or shlex.split(config['cc'])
    if shutil.which(cc[0]) is None:
        sys.exit(f'{cc[0]} not found')
    hosted = not a.freestanding and config.get('hosted', False)
    cxx = a.cxx if hosted and 'cxx' in config else 0
    src, obj, links = directory / 'src', directory / 'obj', directory / 'links'
    for path in (src, obj / 'pie', obj / 'pic', links):
        path.mkdir(parents=True, exist_ok=True)
    pad_every = max(1, a.tus // a.pads) if a.pads else 0
    names = []
    for i in range(a.tus):
        pad = int(a.pad * 1024 * 1024) if pad_every and i % pad_every == 0 else 0
        (src / f'tu{i}.c').write_text(tu_source(i, a.tus, a.funcs, ifunc=a.ifunc, pad=pad))
        names.append(f'tu{i}.c')
    for c in range(cxx):
        (src / f'cx{c}.cc').write_text(cxx_source(c))
        names.append(f'cx{c}.cc')
    (src / 'main.c').write_text(main_source(a.tus, cxx, hosted))
    names.append('main.c')

    base = ['-O1', '-ffunction-sections', '-fdata-sections', '-fcommon', *a.cflags]
    if not a.no_debug:
        base.append('-g')
    if not hosted:
        base += FREESTANDING_FLAGS
    jobs = []
    for kind, pic in (('pie', '-fPIE'), ('pic', '-fPIC')):
        for n, name in enumerate(names):
            compiler = shlex.split(config['cxx']) if name.endswith('.cc') else cc
            # Alternate instruction sets in one link where a target has them.
            mix = config.get('thumb_mix', []) if n % 4 == 1 and name.endswith('.c') else []
            jobs.append([*compiler, *base, *mix, pic, '-c', str(src / name),
                         '-o', str(obj / kind / (name.rsplit('.', 1)[0] + '.o'))])
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        list(pool.map(run, jobs))

    def objects(kind: str, main_only: bool = False) -> list[str]:
        chosen = ['main.c'] if main_only else names
        return [str(obj / kind / (name.rsplit('.', 1)[0] + '.o')) for name in chosen]

    library = str(directory / 'libbig.so')
    shared_inputs = [o for o in objects('pic') if not o.endswith('/main.o')]
    # The soname lets a verifying run pick each linker's own library.
    soname = ['-Wl,-soname,libbig.so'] if hosted else ['-soname', 'libbig.so']
    kinds = {'static': (['-static'], objects('pie')),
             'pie': (['-pie'], objects('pie')),
             'shared': (['-shared', *soname], shared_inputs),
             'dyn': (['-pie'], objects('pie', True) + [library])}
    for kind, (flags, inputs) in kinds.items():
        if hosted:
            driver = shlex.split(config['cxx']) if cxx else cc
            text = subprocess.run([*driver, '-###', *flags, *inputs, '-o', 'OUT'],
                                  capture_output=True, text=True).stderr
            args = driver_link_arguments(text)
        else:
            entry = [] if kind == 'shared' else ['-e', '_start']
            dynamic = {'pie': ['--no-dynamic-linker'],
                       'dyn': ['--dynamic-linker=/lib/ld.so', '--allow-shlib-undefined']}.get(kind, [])
            args = ['-m', config['emulation'], *config.get('link', []), *flags, *entry, *dynamic, *inputs]
        (links / f'{kind}.args').write_text('\n'.join(args) + '\n')
    manifest = dict(target=target, hosted=hosted, emulation=config['emulation'],
                    tus=a.tus, funcs=a.funcs, cxx=cxx, ifunc=a.ifunc, pad_mib=a.pad, pads=a.pads,
                    debug=not a.no_debug, cflags=a.cflags, library=library,
                    qemu=config.get('qemu') if hosted and target not in ('x86_64', 'i386') else None,
                    qemu_cpu=config.get('qemu_cpu'), sysroot=config.get('sysroot'))
    (directory / 'corpus.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def parse(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--target', required=True, choices=sorted(TARGETS))
    parser.add_argument('--tus', type=int, default=400, help='translation units (default 400)')
    parser.add_argument('--funcs', type=int, default=60, help='functions per unit (default 60)')
    parser.add_argument('--cxx', type=int, default=0, help='C++ exception-heavy units (hosted targets with a C++ compiler)')
    parser.add_argument('--ifunc', action='store_true', help='add one IFUNC per unit')
    parser.add_argument('--pad', type=float, default=0.0, help='MiB of .text padding per padded unit')
    parser.add_argument('--pads', type=int, default=0, help='number of padded units')
    parser.add_argument('--freestanding', action='store_true', help='link with -m instead of the libc driver')
    parser.add_argument('--no-debug', action='store_true', help='omit -g')
    parser.add_argument('--cc', type=shlex.split,
                        help='C compiler command replacing the target default, e.g. '
                             '"clang --target=x86_64-linux-gnu" on a host without cross GCC')
    parser.add_argument('--cflags', default='', type=shlex.split,
                        help='extra compiler flags, e.g. "-fcf-protection" or "-mbranch-protection=standard"')
    return parser.parse_args(argv)


if __name__ == '__main__':
    arguments = parse()
    print(json.dumps(generate(arguments.directory, arguments.target, arguments)))
