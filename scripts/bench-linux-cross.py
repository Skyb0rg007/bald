#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Linux-native Mach-O/PE full-link benchmark; structural validation, no execution.

Builds SDK-free synthetic libraries with a reachable chain of functions and data.
Uses warm filesystem pages, fresh outputs, BALD_CACHE=0, and alternating arm order.
This measures cross-link throughput, not target runtime correctness or SDK coverage.
"""
import argparse
from contextlib import nullcontext
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import tempfile

import bench_env
import bench_exec
from reference_lld import reference_lld
from script_support import sha256_file as digest

ROOT = Path(__file__).resolve().parent.parent


def run(argv):
    return subprocess.run(list(map(str, argv)), check=True, capture_output=True,
                          text=True).stdout


def tool(name, llvm_bin):
    path = str(llvm_bin / name) if llvm_bin else shutil.which(name)
    if not path or not Path(path).is_file():
        raise SystemExit(f"Missing {name}; supply --llvm-bin")
    return path


def lld_tools(args):
    """ld64.lld and lld-link: the ones given, else the reference LLD's (the
    pinned toolchain's rust-lld, scripts/reference_lld.py), never PATH's."""
    return (str(args.ld64_lld or reference_lld('ld64.lld')),
            str(args.lld_link or reference_lld('lld-link')))


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, default=ROOT / 'target/release/bald')
    p.add_argument('--llvm-bin', type=Path)
    p.add_argument('--work-dir', type=Path, help='retain generated corpus for profiling')
    p.add_argument('--objects', type=int, default=500)
    p.add_argument('--runs', type=int, default=12)
    p.add_argument('--extra-functions', type=int, default=0)
    p.add_argument('--result', type=Path, required=True)
    p.add_argument('--ld64-lld', type=Path,
                   help='ld64.lld to compare with (default: scripts/reference_lld.py)')
    p.add_argument('--lld-link', type=Path,
                   help='lld-link to compare with (default: scripts/reference_lld.py)')
    return p


def main():
    p = parser()
    args = p.parse_args()
    if platform.system() != 'Linux' or args.objects < 1 or args.runs < 2 or args.extra_functions < 0:
        p.error('requires Linux, positive object count, and at least two runs')
    clang, readobj, nm = [tool(x, args.llvm_bin) for x in ('clang', 'llvm-readobj', 'llvm-nm')]
    macho, pe = lld_tools(args)
    bald = str(args.bald.resolve())
    environment = bench_env.cold_link_environment()
    report = {
        'commit': run(['git', '-C', ROOT, 'rev-parse', 'HEAD']).strip(),
        'host': platform.platform(), 'cpu': next(line.split(':', 1)[1].strip()
            for line in Path('/proc/cpuinfo').read_text().splitlines()
            if line.startswith('model name')),
        'affinity': sorted(os.sched_getaffinity(0)),
        'load_start': os.getloadavg(), 'objects': args.objects,
        'runs': args.runs, 'extra_functions': args.extra_functions, 'environment': environment,
        'regime': 'warm pages; fresh full links; BALD_CACHE=0; default thread policies',
        'validation': 'LLVM parses headers/sections and checks all function exports; no target execution',
        'tools': {name: {'path': path, 'sha256': digest(path),
                         'version': run([path, '--version']).strip()}
                  for name, path in [('bald', bald), ('clang', clang),
                                     ('ld64.lld', macho), ('lld-link', pe)]},
        'cases': [],
    }
    # Store only controlled policy, not unrelated host environment/secrets.
    report['environment'] = {k: environment[k] for k in ('BALD_CACHE', 'LANG', 'LC_ALL', 'TZ')}
    with (nullcontext(str(args.work_dir.resolve())) if args.work_dir else
          tempfile.TemporaryDirectory(prefix='bald-linux-cross-')) as tmp:
        base = Path(tmp)
        for fmt, arch, target in [('macho', 'x86_64', 'x86_64-apple-macos11'),
                                  ('macho', 'arm64', 'arm64-apple-macos11'),
                                  ('pe', 'x86_64', 'x86_64-pc-windows-msvc'),
                                  ('pe', 'arm64', 'aarch64-pc-windows-msvc')]:
            d = base / f'{fmt}-{arch}'
            d.mkdir(parents=True, exist_ok=True)
            sources = []
            for i in range(args.objects):
                src = d / f's{i}.c'
                export = '__declspec(dllexport) ' if fmt == 'pe' else ''
                decl = f'extern int step{i+1}(int);' if i+1 < args.objects else ''
                expr = f'step{i+1}(x + val{i})' if decl else f'x + val{i}'
                src.write_text(f'{decl}\nvolatile int val{i} = 1;\n'
                               f'{export}int step{i}(int x) {{ return {expr}; }}\n' +
                               ''.join(f'{export}int extra{i}_{j}(int x) {{ return step{i}(x) + {j}; }}\n'
                                       for j in range(args.extra_functions)))
                sources.append(src)
            def compile_one(src):
                run([clang, '-target', target, '-O1', '-ffreestanding', '-c', src,
                     '-o', src.with_suffix('.o')])
            with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
                list(pool.map(compile_one, sources))
            objs = [str(src.with_suffix('.o')) for src in sources]
            case = {'format': fmt, 'arch': arch,
                    'input_sha256': hashlib.sha256(b''.join(Path(o).read_bytes() for o in objs)).hexdigest(),
                    'input_bytes': sum(Path(o).stat().st_size for o in objs), 'arms': {}, 'schedule': []}
            expected = {f'step{i}' for i in range(args.objects)}
            expected.update(f'extra{i}_{j}' for i in range(args.objects)
                            for j in range(args.extra_functions))
            for name, linker in [('bald', bald), ('lld', macho if fmt == 'macho' else pe)]:
                out = d / (name + ('.dylib' if fmt == 'macho' else '.dll'))
                if fmt == 'macho':
                    command = [linker, '-dylib', '-arch', arch, '-platform_version',
                               'macos', '11.0', '11.0', '-o', str(out), *objs]
                else:
                    command = [linker, '/dll', '/noentry', '/nodefaultlib',
                               '/machine:' + ('x64' if arch == 'x86_64' else 'arm64'),
                               '/out:' + str(out), *objs]
                case['arms'][name] = {'command': command, 'samples_ms': []}
            def sample(name):
                arm = case['arms'][name]
                command = arm['command']
                out = d / (name + ('.dylib' if fmt == 'macho' else '.dll'))
                out.unlink(missing_ok=True)
                elapsed, code, drained, diagnostic = bench_exec.run(
                    command, cwd=d, environment=environment)
                if code or not drained:
                    raise RuntimeError(f'{fmt}/{arch}/{name}: {diagnostic}')
                headers = run([readobj, '--file-headers', '--sections', out])
                want = 'x86_64' if arch == 'x86_64' else 'aarch64'
                if f'Arch: {want}' not in headers:
                    raise RuntimeError(f'Unexpected output architecture: {headers}')
                if fmt == 'pe':
                    exports = set(re.findall(r'Name: ((?:step\d+|extra\d+_\d+))\b', run([readobj, '--coff-exports', out])))
                else:
                    exports = set(re.findall(r'\b_((?:step\d+|extra\d+_\d+))\b', run([nm, '--extern-only', '--defined-only', out])))
                if exports != expected:
                    raise RuntimeError(f'{fmt}/{arch}/{name}: missing or unexpected function exports')
                arm['output_bytes'] = out.stat().st_size
                return elapsed
            for name in case['arms']:
                sample(name)
                sample(name)
            for round_index in range(args.runs):
                order = ['bald', 'lld'] if round_index % 2 == 0 else ['lld', 'bald']
                case['schedule'].append(order)
                for name in order:
                    case['arms'][name]['samples_ms'].append(sample(name))
            for arm in case['arms'].values():
                arm['median_ms'] = statistics.median(arm['samples_ms'])
                arm['best_ms'] = min(arm['samples_ms'])
            case['lld_over_bald_median'] = (case['arms']['lld']['median_ms'] /
                                            case['arms']['bald']['median_ms'])
            report['cases'].append(case)
            print(f"{fmt}/{arch}: bald {case['arms']['bald']['median_ms']:.3f} ms, "
                  f"lld {case['arms']['lld']['median_ms']:.3f} ms, "
                  f"ratio {case['lld_over_bald_median']:.2f}x", flush=True)
    report['load_end'] = os.getloadavg()
    args.result.parent.mkdir(parents=True, exist_ok=True)
    args.result.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
