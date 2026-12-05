#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Replay source edits through a Debug LLVM build and time each linker's relink.

Diagnostic dev-loop benchmark for native Windows. It keeps its own LLVM source
worktree and Debug build (the pinned application corpus stays untouched). After
an initial build, every step edits one function in a clang library source,
rebuilds the target's inputs with ninja (objects and static libraries, never the
final link), then relinks with each arm in rotated order. Each arm keeps its own
output directory, so incremental arms see their own previous output:

- bald-incremental: /INCREMENTAL with Bald's relink cache
- bald-full: /INCREMENTAL:NO, BALD_CACHE=0
- link-incremental: MSVC link.exe /INCREMENTAL (its .ilk)
- lld: lld-link (always a full link)
- rad: RAD Linker (always a full link)

Bald's --stats line says whether a relink patched, null-linked or fell back,
and why. Every arm's output runs `clang --version` and compiles a fixture after
each step, outside the timer.
"""
from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import time

import windows_app_common as common
from script_support import save_json

TAG = 'llvmorg-22.1.8'
REVISION = 'ca7933e47d3a3451d81e72ac174dcb5aa28b59d1'
URL = 'https://github.com/llvm/llvm-project.git'
# Library sources that clang.exe links through static libraries.
# Moderate translation units a Debug clang compiles in seconds; any C++
# file runs the edited Sema, AST and CodeGen code.
EQUIVALENCE_SOURCES = ['llvm/lib/Support/StringRef.cpp', 'llvm/lib/Support/APInt.cpp',
                       'clang/lib/Basic/Diagnostic.cpp']
SOURCES = [
    'clang/lib/Sema/SemaDecl.cpp', 'clang/lib/Sema/SemaExpr.cpp', 'clang/lib/CodeGen/CGExpr.cpp',
    'clang/lib/AST/ASTContext.cpp', 'clang/lib/Parse/ParseDecl.cpp', 'clang/lib/Driver/Driver.cpp',
    'clang/lib/Lex/Preprocessor.cpp', 'llvm/lib/IR/Verifier.cpp', 'llvm/lib/Transforms/Scalar/GVN.cpp',
    'llvm/lib/CodeGen/MachineFunction.cpp', 'llvm/lib/Support/raw_ostream.cpp',
    'clang/lib/Frontend/CompilerInstance.cpp',
]
KINDS = ['lines', 'body', 'print', 'helper']
# Also available with --kinds; not in the default replay, which stays comparable.
EXTRA_KINDS = ['call']
ARMS = ['bald-incremental', 'bald-full', 'link-incremental', 'lld', 'rad']
FUNCTION = re.compile(r'^(?!(?:namespace|class|struct|enum|union|extern|template|static_assert|if|for|while|switch|do|else|case|default|return|typedef|using)\b)'
                      r'[A-Za-z_~][^;#{}]*\)\s*(?:const\s*)?(?:override\s*)?(?:noexcept\s*)?\{\s*$')
FIXTURE = 'template <int N> struct F { static constexpr int v = N * F<N - 1>::v; };\n' \
          'template <> struct F<0> { static constexpr int v = 1; };\n' \
          'static_assert(F<6>::v == 720);\nint main() { return F<3>::v - 6; }\n'


def log_run(command, cwd, log, env=None, check=True):
    print('RUN', subprocess.list2cmdline([str(a) for a in command])[:300], flush=True)
    with log.open('ab') as output:
        process = subprocess.run([str(a) for a in command], cwd=cwd, env=env, stdout=output,
                                 stderr=subprocess.STDOUT)
    if check and process.returncode:
        raise RuntimeError(f'command failed ({process.returncode}); see {log}')
    return process.returncode


def worktree(root: Path, log: Path) -> Path:
    pinned = root / 'llvm-project'
    if not pinned.exists():
        log_run(['git', 'clone', '--depth', '1', '--branch', TAG, URL, pinned], root, log)
    if subprocess.check_output(['git', '-C', str(pinned), 'rev-parse', 'HEAD'], text=True).strip() != REVISION:
        raise ValueError(f'{pinned} is not at {REVISION}')
    source = root / 'llvm-replay-src'
    if not source.exists():
        log_run(['git', '-C', pinned, 'worktree', 'add', '--detach', source, REVISION], root, log)
    return source


def configure(root: Path, source: Path, llvm: Path, python: Path, env: dict, log: Path) -> Path:
    build = root / 'llvm-replay-build'
    if (build / 'build.ninja').exists():
        return build
    cmake = python.parent / 'cmake.exe'
    # Debug libraries with embedded (/Z7) CodeView, as a developer edit loop
    # builds them; the final link is timed separately for every arm.
    log_run([cmake, '-G', 'Ninja', '-S', source / 'llvm', '-B', build, '-DCMAKE_BUILD_TYPE=Debug',
             '-DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=Embedded',
             '-DCMAKE_C_COMPILER=' + str(llvm / 'bin/clang-cl.exe'),
             '-DCMAKE_CXX_COMPILER=' + str(llvm / 'bin/clang-cl.exe'),
             '-DCMAKE_LINKER=' + str(root / 'capture-bin/lld-link.exe'),
             '-DLLVM_ENABLE_PROJECTS=clang', '-DLLVM_TARGETS_TO_BUILD=X86', '-DLLVM_INCLUDE_TESTS=OFF',
             '-DLLVM_INCLUDE_BENCHMARKS=OFF', '-DLLVM_INCLUDE_EXAMPLES=OFF', '-DLLVM_ENABLE_ZLIB=OFF',
             '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF', '-DLLVM_ENABLE_LIBEDIT=OFF',
             '-DLLVM_OPTIMIZED_TABLEGEN=ON'], root, log, env)
    return build


def direct_inputs(build: Path, ninja: Path, target: str) -> list[str]:
    text = subprocess.check_output([str(ninja), '-C', str(build), '-t', 'query', target], text=True)
    inputs, active = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == 'input: link' or stripped.startswith('input:'):
            active = True
            continue
        if stripped.startswith('outputs:'):
            break
        if active and stripped and stripped not in ('|', '||'):
            inputs.append(stripped.removeprefix('| ').removeprefix('|| '))
    return inputs


def functions(text: str) -> list[int]:
    lines = text.split('\n')
    found = []
    for i, line in enumerate(lines):
        if FUNCTION.match(line) and 'constexpr' not in line and 'consteval' not in line \
                and (i == 0 or not lines[i - 1].rstrip().endswith('\\')):
            found.append(i)
    return found


def edit(text: str, kind: str, step: int, rng: random.Random) -> str:
    lines = text.split('\n')
    at = rng.choice(functions(text)) + 1
    tag = f'BALD_REPLAY_{step}'
    if kind == 'lines':
        lines.insert(at, f'  // {tag}: a comment that moves every later line')
    elif kind == 'body':
        lines.insert(at, f'  {{ volatile int {tag.lower()} = {step}; (void){tag.lower()}; }}')
    elif kind == 'print':
        lines.insert(at, f'  if (::getenv("{tag}")) ::fputs("{tag}\\n", stderr);')
        lines.insert(0, '#include <cstdio>\n#include <cstdlib>')
    elif kind == 'call':
        # A new call to the C library, as an edit makes without new includes.
        lines.insert(at, f'  if (::getenv("{tag}")) ::abort();')
    else:
        lines.insert(at, f'  {{ volatile int r = baldReplayHelper{step}({step}); (void)r; }}')
        lines.insert(at - 1, f'static int baldReplayHelper{step}(int x) {{ return x * {step} + 1; }}')
    return '\n'.join(lines)


def arm_arguments(values: list[str], output: Path, arm: str, lib: str) -> list[str]:
    # Every arm searches the same explicit directories (RAD ignores LIB).
    out = [f'/LIBPATH:{path}' for path in lib.split(';') if path]
    for value in values:
        item = common.option(value)
        if item and item[0] in ('out', 'pdb', 'implib', 'incremental', 'ilk', 'manifestfile'):
            continue
        if item and item[0] == 'opt' and 'icf' in item[1].lower():
            continue
        out.append(value)
    out += [f'/OUT:{output}', f'/PDB:{output.with_suffix(".pdb")}']
    out.append('/INCREMENTAL' if arm in ('bald-incremental', 'link-incremental') else '/INCREMENTAL:NO')
    if arm == 'rad':
        out += ['/rad_env_lib:no', '/rad_large_pages:no']
    return out


def wait_for_workers(executable: Path, limit: float = 120.0) -> float:
    """Wait, untimed, for a Bald link's early-exit worker to finish its teardown
    and deferred recording, so the next arm does not share the machine with it
    (a build never runs another link of the same output alongside). Returns
    the seconds waited."""
    started = time.perf_counter()
    name = executable.name
    while time.perf_counter() - started < limit:
        listed = subprocess.run(['tasklist', '/FI', f'IMAGENAME eq {name}', '/FO', 'CSV', '/NH'],
                                capture_output=True, text=True, errors='replace').stdout
        if f'"{name}"' not in listed:
            break
        time.sleep(0.1)
    return time.perf_counter() - started


def outcome(text: str) -> str:
    if 'null-link' in text:
        return 'null'
    if 'patch-link' in text:
        return 'patched'
    reasons = re.findall(r'(?:fell back to full link|declined): (.*)', text)
    return 'full: ' + ' / '.join(reasons) if reasons else 'full'


def validate(executable: Path, fixture: Path, directory: Path) -> str | None:
    try:
        version = subprocess.run([str(executable), '--version'], capture_output=True, text=True, timeout=120)
        if version.returncode or 'clang version' not in version.stdout:
            return f'--version failed: {version.returncode}'
        built = directory / 'fixture.exe'
        compiled = subprocess.run([str(executable), '--driver-mode=cl', '/nologo', '/O1', str(fixture),
                                   '/Fe' + str(built), '/Fo' + str(directory / 'fixture.obj')],
                                  capture_output=True, text=True, timeout=300, cwd=directory)
        if compiled.returncode:
            return 'fixture compile failed: ' + (compiled.stdout + compiled.stderr)[-400:]
        if subprocess.run([str(built)], timeout=60).returncode != 0:
            return 'fixture returned nonzero'
    except (OSError, subprocess.TimeoutExpired) as error:
        return str(error)
    return None


def deep_check(executable: Path, llvm: Path, source: Path, directory: Path) -> str | None:
    """Read the whole PDB back, and stop a debugger in an edited file: the
    line it reports must be at the function in today's source."""
    pdb = executable.with_suffix('.pdb')
    pdbutil = llvm / 'bin/llvm-pdbutil.exe'
    dumps = [['-summary', '-modules', '-section-contribs', '-globals', '-publics'], ['-types', '-ids'], ['-symbols']]
    running = [subprocess.Popen([str(pdbutil), 'dump', *flags, str(pdb)], stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True) for flags in dumps]
    for flags, process in zip(dumps, running):
        _, errors = process.communicate(timeout=900)
        if process.returncode or 'error' in errors.lower():
            return f'llvm-pdbutil dump {" ".join(flags)}: {process.returncode} {errors[-300:]}'
    python = subprocess.run(['uv', 'python', 'find', '--managed-python', '3.11'], capture_output=True, text=True).stdout.strip()
    env = dict(os.environ)
    if python:
        env['PYTHONHOME'] = str(Path(python).parent)
        env['PATH'] = str(Path(python).parent) + os.pathsep + env['PATH']
    lit = directory / 'lit.c'
    lit.write_text('int main(void) { return 1234 + 5; }\n')
    function = 'ActOnNumericConstant'
    debug = subprocess.run([str(llvm / 'bin/lldb.exe'), '--batch', '-o', f'b clang::Sema::{function}', '-o', 'run',
                            '-o', 'source info', '--', str(executable), '-cc1', '-fsyntax-only', str(lit)],
                           capture_output=True, text=True, timeout=900, env=env, cwd=directory)
    found = re.search(r'SemaExpr\.cpp:(\d+)', debug.stdout)
    if 'stop reason = breakpoint' not in debug.stdout or not found:
        return 'lldb did not stop in SemaExpr.cpp: ' + debug.stdout[-400:]
    line = int(found.group(1))
    text = (source / 'clang/lib/Sema/SemaExpr.cpp').read_text(errors='replace').split('\n')
    if not any(function in text[i] for i in range(max(0, line - 6), min(len(text), line + 1))):
        return f'lldb stopped at SemaExpr.cpp:{line}, which is not at {function}'
    return None


def sizes(executable: Path) -> dict:
    files = {'image': executable, 'pdb': executable.with_suffix('.pdb'),
             'state': Path(f'{executable}.bald-cache.d') / f'{executable.name}.bald-cache.pe-incr'}
    return {name: path.stat().st_size for name, path in files.items() if path.exists()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'C:\bald-workloads'))
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--prepare-only', action='store_true', help='Configure and build the replay tree, then stop')
    parser.add_argument('--steps', type=int, default=12)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--kinds', nargs='+', choices=KINDS + EXTRA_KINDS, default=KINDS,
                        help='Edit kinds, used in turn')
    parser.add_argument('--sources', nargs='+', default=SOURCES, help='Files to edit, in turn')
    parser.add_argument('--edits-per-file', type=int, default=3,
                        help='Consecutive edits to each file, as an edit loop revisits one file')
    parser.add_argument('--arms', nargs='+', choices=ARMS, default=ARMS)
    parser.add_argument('--order-offset', type=int, default=0,
                        help='Rotate the arm order by this much more; repeated replays pass 0, 1, ... so each arm '
                        'takes the fresh link first once')
    parser.add_argument('--jobs', type=int, default=os.cpu_count())
    parser.add_argument('--target', default='clang')
    parser.add_argument('--evidence', type=Path, default=Path(os.environ.get('USERPROFILE', '.')) / 'bald-results/incremental')
    parser.add_argument('--no-validate', action='store_true')
    parser.add_argument('--deep-every', type=int, default=0,
                        help='Every N steps, read the whole PDB back and check a debugger stop in an edited file')
    parser.add_argument('--equivalence-every', type=int, default=0,
                        help='Every N steps, compile --equivalence-sources with each Bald arm\'s and LLD\'s clang '
                        'and require byte-identical objects')
    parser.add_argument('--equivalence-sources', nargs='+', default=EQUIVALENCE_SOURCES)
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Run on native Windows after loading windows-env.ps1')
    if not args.bald and not args.prepare_only:
        parser.error('--bald is required unless --prepare-only')
    root = args.root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    directory = args.evidence / datetime.now(timezone.utc).strftime('replay-%Y%m%d-%H%M%S')
    directory.mkdir(parents=True)
    log = directory / 'build.log'
    report_path = directory / 'replay.json'
    bald = args.bald.resolve() if args.bald else Path('bald.exe')
    tools = {'bald-incremental': bald, 'bald-full': bald, 'lld': args.llvm / 'bin/lld-link.exe',
             'link-incremental': Path(shutil.which('link.exe') or 'link.exe'),
             'rad': Path(shutil.which('radlink.exe') or 'radlink.exe')}
    report = {'schema': 'bald.windows-incremental-replay', 'performance_claim_allowed': False,
              'bald': common.record(bald) if args.bald else None, 'arms': args.arms, 'seed': args.seed,
              'tools': {arm: str(tools[arm]) for arm in args.arms}, 'steps': []}
    print('REPORT', report_path, flush=True)

    python = root / 'python/Scripts/python.exe'
    if not python.is_file():
        log_run(['uv', 'venv', '--managed-python', '--python', '3.13', root / 'python'], root, log)
    log_run(['uv', 'pip', 'install', '--python', python, 'cmake==3.31.6', 'ninja==1.11.1.4'], root, log)
    ninja = python.parent / 'ninja.exe'
    prepare = common_prepare()
    prepare.shim(root)
    source = worktree(root, log)
    env = prepare.capture_environment(root, 'replay', args.llvm, python)
    env['PATH'] = str(python.parent) + os.pathsep + env['PATH']
    capture = root / 'llvm-replay-capture'
    env.update(BALD_CAPTURE_NAME='replay', BALD_CAPTURE_MATCH=args.target + '.exe',
               BALD_CAPTURE_DIRECTORY=str(capture))
    build = configure(root, source, args.llvm, python, env, log)
    target = f'bin/{args.target}.exe'
    if not (capture / 'capture.json').exists():
        log_run([ninja, '-C', build, '-j', args.jobs, target], build, log, env)
    manifest = json.loads((capture / 'capture.json').read_text())
    values = common.expand(manifest['original_arguments'], Path(manifest['cwd']))
    inputs = direct_inputs(build, ninja, target)
    fixture = directory / 'fixture.cpp'
    fixture.write_text(FIXTURE)
    subprocess.run(['git', '-C', str(source), 'checkout', '--', '.'], check=True)
    log_run([ninja, '-C', build, '-j', args.jobs, *inputs], build, log, env)
    if args.prepare_only:
        return 0

    # One untimed link per arm first, as the Chromium replay does: otherwise
    # step 0's first arm alone pays a new linker's first start (its pages,
    # a scan of a freshly built executable) and inputs just compiled.
    for arm in args.arms:
        warm = root / 'llvm-replay-out' / f'{arm}-warmup'
        shutil.rmtree(warm, ignore_errors=True)
        warm.mkdir(parents=True)
        lib = manifest.get('lib_environment') or env.get('LIB', '')
        common.response(warm / 'link.rsp', arm_arguments(values, warm / f'{args.target}.exe', arm, lib))
        link_env = dict(env)
        link_env['LIB'] = manifest.get('lib_environment', env.get('LIB', ''))
        link_env['BALD_CACHE'] = '0'
        subprocess.run([str(tools[arm]), '@' + str(warm / 'link.rsp')], cwd=manifest['cwd'], env=link_env,
                       capture_output=True, check=False)
        if arm.startswith('bald'):
            wait_for_workers(tools[arm])
        shutil.rmtree(warm, ignore_errors=True)

    commands = (compile_commands(build, ninja, args.equivalence_sources, source)
                if args.equivalence_every else {})
    rng = random.Random(args.seed)
    for step in range(args.steps + 1):
        record = {'step': step, 'links': {}}
        if step:
            path = source / args.sources[(step - 1) // args.edits_per_file % len(args.sources)]
            kind = args.kinds[(step - 1) % len(args.kinds)]
            original = path.read_text(encoding='utf-8')
            path.write_text(edit(original, kind, step, rng), encoding='utf-8')
            record.update(file=str(path.relative_to(source)), kind=kind)
            started = time.perf_counter()
            if log_run([ninja, '-C', build, '-j', args.jobs, *inputs], build, log, env, check=False):
                path.write_text(original, encoding='utf-8')
                record['compile_failed'] = True
                log_run([ninja, '-C', build, '-j', args.jobs, *inputs], build, log, env)
            record['rebuild_seconds'] = time.perf_counter() - started
        turn = (step + args.order_offset) % len(args.arms)
        order = args.arms[turn:] + args.arms[:turn]
        for arm in order:
            out_dir = root / 'llvm-replay-out' / arm
            if step == 0:
                # A replay starts from fresh links: an earlier replay's
                # output and relink cache would let step 0 patch.
                shutil.rmtree(out_dir, ignore_errors=True)
            out_dir.mkdir(parents=True, exist_ok=True)
            executable = out_dir / f'{args.target}.exe'
            rsp = out_dir / 'link.rsp'
            lib = manifest.get('lib_environment') or env.get('LIB', '')
            common.response(rsp, arm_arguments(values, executable, arm, lib))
            command = [str(tools[arm]), '@' + str(rsp)]
            if arm.startswith('bald'):
                command.insert(1, '--stats')
            link_env = dict(env)
            link_env['LIB'] = manifest.get('lib_environment', env.get('LIB', ''))
            link_env.pop('BALD_CACHE', None)
            if arm == 'bald-full':
                link_env['BALD_CACHE'] = '0'
            started = time.perf_counter()
            process = subprocess.run(command, cwd=manifest['cwd'], env=link_env, capture_output=True, text=True,
                                     errors='replace')
            seconds = time.perf_counter() - started
            (out_dir / f'link-{step}.log').write_text(process.stdout + process.stderr, encoding='utf-8')
            sample = {'seconds': seconds, 'exit_code': process.returncode}
            if arm.startswith('bald'):
                sample['worker_seconds'] = wait_for_workers(tools[arm])
            if arm.startswith('bald'):
                sample['outcome'] = outcome(process.stderr)
            if process.returncode == 0 and not args.no_validate:
                check_dir = out_dir / 'check'
                shutil.rmtree(check_dir, ignore_errors=True)
                check_dir.mkdir()
                failure = validate(executable, fixture, check_dir)
                if not failure and arm.startswith('bald') and args.deep_every and step % args.deep_every == 0:
                    failure = deep_check(executable, args.llvm, source, check_dir)
                    sample['deep_checked'] = True
                if failure:
                    sample['validation_failure'] = failure
            if arm.startswith('bald'):
                sample['sizes'] = sizes(executable)
            record['links'][arm] = sample
            print(f'step {step} {arm}: {seconds:.3f}s {sample.get("outcome", "")} '
                  f'{"FAILED " + str(process.returncode) if process.returncode else ""}'
                  f'{sample.get("validation_failure", "")}'
                  f'{" deep-checked" if sample.get("deep_checked") else ""}'
                  f'{" sizes " + str(sample["sizes"]) if "sizes" in sample else ""}', flush=True)
        if args.equivalence_every and step % args.equivalence_every == 0:
            built = {arm: root / 'llvm-replay-out' / arm / f'{args.target}.exe'
                     for arm in ('bald-full', 'bald-incremental', 'lld') if arm in args.arms
                     and record['links'].get(arm, {}).get('exit_code') == 0}
            hashes = equivalence(built, commands, build, directory / 'equivalence')
            record['equivalence'] = hashes
            reference = next(iter(hashes.values()), {})
            differing = sorted({arm for arm, sums in hashes.items() if sums != reference}
                               | {arm for arm, sums in hashes.items() if any(v.startswith('failed') for v in sums.values())})
            if differing:
                record['equivalence_failure'] = differing
            print(f'step {step} equivalence: {"differs: " + ", ".join(differing) if differing else "identical"} '
                  f'across {", ".join(hashes)}', flush=True)
        report['steps'].append(record)
        save_json(report_path, report)
    subprocess.run(['git', '-C', str(source), 'checkout', '--', '.'], check=True)
    print('REPORT', report_path, flush=True)


def compile_commands(build: Path, ninja: Path, sources: list[str], source: Path) -> dict[str, str]:
    database = json.loads(subprocess.check_output([str(ninja), '-C', str(build), '-t', 'compdb'], text=True))
    wanted = {str((source / name).resolve()).lower(): name for name in sources}
    commands = {}
    for entry in database:
        file = Path(entry['file'])
        file = file if file.is_absolute() else Path(entry['directory']) / file
        name = wanted.get(str(file.resolve()).lower())
        if name and name not in commands:
            commands[name] = entry['command']
    missing = [name for name in sources if name not in commands]
    if missing:
        raise SystemExit(f'no compile command for {missing}')
    return commands


def equivalence(executables: dict[str, Path], commands: dict[str, str], build: Path, directory: Path) -> dict:
    """Compile each source with each arm's compiler from one fixed path (Clang
    records its own path and the working directory in debug information)
    and hash the objects: the arms link one set of objects, so they must
    agree byte for byte."""
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    compiler = directory / 'clang.exe'
    hashes = {}
    for arm, executable in executables.items():
        shutil.copyfile(executable, compiler)
        hashes[arm] = {}
        for name, command in commands.items():
            output = directory / 'equivalence.obj'
            output.unlink(missing_ok=True)
            # The command's first token is the build's clang-cl.
            rest = command.split(' ', 1)[1] if not command.startswith('"') else command[command.index('"', 1) + 1:]
            rest = re.sub(r'/Fo\S+', lambda _: '/Fo' + str(output), rest)
            # /Brepro: no timestamps, so equal compilers give equal bytes.
            line = f'"{compiler}" --driver-mode=cl /Brepro {rest}'
            done = subprocess.run(line, cwd=build, capture_output=True, text=True, errors='replace', timeout=1800)
            hashes[arm][name] = (hashlib.sha256(output.read_bytes()).hexdigest() if done.returncode == 0 and output.exists()
                                 else f'failed {done.returncode}: {(done.stdout + done.stderr)[-300:]}')
    return hashes


def common_prepare():
    from script_support import load_script
    return load_script('prepare-windows-apps.py', 'prepare_apps')


if __name__ == '__main__':
    sys.exit(main())
