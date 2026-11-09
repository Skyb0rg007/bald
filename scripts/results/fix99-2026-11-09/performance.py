#!/usr/bin/env python3
"""Fix99 optimized-link instruction controls; no shipping wall-time qualification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import sys

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "scripts"))
import bench_env
import bench_exec

VALROOT = Path('/workspace/.bald-tools/valgrind')

def checked(command, **kwargs):
    p = subprocess.run(list(map(str, command)), text=True, capture_output=True, **kwargs)
    if p.returncode:
        raise RuntimeError(f'{command}: {p.stderr}')
    return p

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def prepare(root, functions):
    root.mkdir(parents=True, exist_ok=True)
    texts = {
        'elf': '.text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n',
        'pe': '.text\n.globl entry\nentry: ret\n',
        'macho': '.text\n.globl _entry\n_entry: ret\n',
    }
    triples = {'elf': 'x86_64-linux-gnu', 'pe': 'x86_64-pc-windows-msvc',
               'macho': 'x86_64-apple-macos11'}
    for kind, text in texts.items():
        prefix = '_' if kind == 'macho' else ''
        for n in range(functions):
            text += f'.globl {prefix}func{n}\n{prefix}func{n}: mov ${n},%eax; ret\n'
        text += '.data\n.p2align 3\n'
        for n in range(functions):
            text += f'.quad {prefix}func{n}\n'
        if kind == 'macho':
            text += '.subsections_via_symbols\n'
        source = root / f'{kind}.s'
        source.write_text(text)
        checked(['llvm-mc', '-filetype=obj', '-triple', triples[kind], source,
                 '-o', root / f'{kind}.o'])
    # A separate same-sized input permits a sparse relink without assembling
    # during measurement or changing the large anchor object.
    for value in [41, 42]:
        source = root / f'patch-{value}.s'
        source.write_text(f'.text\n.globl _patched\n_patched: mov ${value},%eax; ret\n.subsections_via_symbols\n')
        checked(['llvm-mc', '-filetype=obj', '-triple', triples['macho'], source,
                 '-o', root / f'patch-{value}.o'])

def quiet_host(root, wall_time=True):
    usage = shutil.disk_usage(root)
    reserve = max(20 * 1024**3, usage.total // 10) if wall_time else usage.total // 10
    if usage.free < reserve:
        raise RuntimeError('insufficient disk reserve for declared measurement mode')
    busy = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit():
            continue
        try:
            name = (proc / 'comm').read_text().strip()
            state = (proc / 'stat').read_text().rsplit(')', 1)[1].split()[0]
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if state != 'Z' and name in {'rustc', 'cargo', 'clang', 'clang++', 'cc1', 'cc1plus', 'rust-lld'}:
            busy.append((proc.name, name))
    if busy:
        raise RuntimeError(f'compiler interference: {busy}')

def command(kind, driver, root, image):
    common = ['--no-fork', '--threads=1']
    if kind == 'elf':
        return [driver, *common, '-e', '_start', '-o', image, root / 'elf.o']
    if kind == 'pe':
        return [driver, *common, '/entry:entry', '/subsystem:console', '/nodefaultlib',
                '/timestamp:0', '/out:' + str(image), root / 'pe.o']
    return [driver, *common, '-dylib', '-arch', 'x86_64', '-platform_version', 'macos', '11', '11',
            '-install_name', '/usr/lib/performance-control.dylib', '-no_fixup_chains',
            '-o', image, root / 'macho.o']

def inspect(kind, image, environment):
    if kind == 'elf':
        checked([image], env=environment)
    else:
        checked(['llvm-readobj', '--file-headers', '--sections', image])

def inspect_patch(image, value):
    symbols = checked(['llvm-nm', '--defined-only', image]).stdout
    address = next(int(row.split()[0], 16) for row in symbols.splitlines()
                   if row.split()[-1:] == ['_patched'])
    data = image.read_bytes()
    at = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        kind, size = struct.unpack_from('<II', data, at)
        if kind == 0x19:
            for section in range(struct.unpack_from('<I', data, at + 64)[0]):
                header = at + 72 + section * 80
                start, length, offset = struct.unpack_from('<QQI', data, header + 32)
                if start <= address < start + length:
                    body = data[offset + address - start:offset + address - start + 6]
                    if body != b'\xb8' + value.to_bytes(4, 'little') + b'\xc3':
                        raise RuntimeError(f'patched function has wrong code: {body.hex()}')
                    return
        at += size
    raise RuntimeError('patched function not mapped into a section')

def sparse_command(driver, root, directory, image):
    return [driver, '--no-fork', '--threads=1', '--stats', '--incremental', '-dylib',
            '-arch', 'x86_64', '-platform_version', 'macos', '11', '11',
            '-install_name', '/usr/lib/performance-sparse.dylib', '-no_fixup_chains',
            '-o', image, root / 'macho.o', directory / 'helper.o']

def sparse_prepare(driver, root, directory, environment, instrument=()):
    cache = directory / 'sparse-cache'
    shutil.rmtree(cache, ignore_errors=True)
    image = directory / 'sparse.dylib'
    image.unlink(missing_ok=True)
    environment = dict(environment, BALD_CACHE=str(cache))
    shutil.copyfile(root / 'patch-41.o', directory / 'helper.o')
    cmd = sparse_command(driver, root, directory, image)
    # The cache keys the running executable identity. Valgrind has a distinct
    # executable namespace, so an instrumented patch needs an instrumented warmup.
    checked([*instrument, *cmd], cwd=root, env=environment)
    inspect_patch(image, 41)
    shutil.copyfile(root / 'patch-42.o', directory / 'helper.o')
    return cmd, image, environment

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--control', type=Path)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--functions', type=int, default=5000)
    parser.add_argument('--cases', nargs='+', choices=['elf','pe','macho','sparse'], default=['elf','pe','macho','sparse'])
    parser.add_argument('--instructions-only', action='store_true',
                        help='collect no wall samples; retain10%% disk-safety reserve')
    parser.add_argument('--valgrind', type=Path, default=VALROOT / 'usr/bin/valgrind')
    args = parser.parse_args()
    root = args.work.resolve()
    if args.prepare_only:
        prepare(root, args.functions)
        print(json.dumps({p.name: sha(p) for p in root.glob('*.o')}, indent=2))
        return
    if not args.control or not args.candidate:
        parser.error('--control and --candidate required')
    quiet_host(root, not args.instructions_only)
    env = bench_env.cold_link_environment()
    env.update(RAYON_NUM_THREADS='1', VALGRIND_LIB=str(VALROOT / 'usr/libexec/valgrind'))
    arms = {'control': args.control.resolve(), 'candidate': args.candidate.resolve()}
    fixtures = {p.name: sha(p) for p in root.glob('*.o')}
    drivers = {}
    for arm, binary in arms.items():
        directory = root / arm
        directory.mkdir(exist_ok=True)
        for kind, flavor in [('elf', 'ld.lld'), ('pe', 'lld-link'), ('macho', 'ld64.lld')]:
            target = directory / flavor
            target.unlink(missing_ok=True)
            target.symlink_to(binary)
            drivers[arm, kind] = target
    result = dict(binaries={arm: dict(path=str(path), sha256=sha(path)) for arm, path in arms.items()},
                  fixtures=fixtures, events='Callgrind Ir', rounds=3, strict_instruction_budget=1.01,
                  wall_qualification=False, structural_only=['pe', 'macho'], cases=[])
    result['valgrind'] = dict(path=str(args.valgrind), sha256=sha(args.valgrind),
                             version=checked([args.valgrind, '--version'], env=env).stdout.strip())
    result['host'] = dict(zip(['system', 'node', 'release', 'version', 'machine'], os.uname()))
    result['filesystem'] = checked(['stat', '-f', '-c', '%T', root]).stdout.strip()
    result['declared_cases'] = args.cases
    result['measurement_mode'] = 'instruction-only' if args.instructions_only else 'development-wall-and-instruction'
    result['disk_reserve_policy'] = '10% output safety, no wall samples' if args.instructions_only else '20GiB and10%'
    def save():
        (root / 'performance.json').write_text(json.dumps(result, indent=2) + '\n')
    save()
    for kind in ['elf', 'pe', 'macho']:
        if kind not in args.cases:
            continue
        image = root / ('cold-' + kind)
        outputs = {}
        for arm in arms:
            checked(command(kind, drivers[arm, kind], root, image), env=env)
            inspect(kind, image, env)
            outputs[arm] = image.read_bytes()
        if outputs['control'] != outputs['candidate']:
            raise RuntimeError(f'{kind}: control output differs; ordinary-control eligibility failed')
        rows = []
        for pair in range(3):
            row = dict(pair=pair)
            for arm in (['control', 'candidate'] if pair % 2 == 0 else ['candidate', 'control']):
                quiet_host(root, not args.instructions_only)
                image.unlink(missing_ok=True)
                cmd = command(kind, drivers[arm, kind], root, image)
                if args.instructions_only:
                    checked(cmd, cwd=root, env=env)
                    milliseconds = None
                else:
                    milliseconds, code, drained, stderr = bench_exec.run(list(map(str, cmd)), cwd=root, environment=env)
                    if code or not drained:
                        raise RuntimeError(f'{kind} {arm}: {stderr}')
                if image.read_bytes() != outputs[arm]:
                    raise RuntimeError(f'{kind} nondeterministic output')
                inspect(kind, image, env)
                quiet_host(root, not args.instructions_only)
                image.unlink(missing_ok=True)
                profile = root / f'{kind}-{pair}-{arm}.callgrind'
                instrument = [args.valgrind, '--tool=callgrind', '--quiet', '--cache-sim=no', '--branch-sim=no',
                              '--extra-debuginfo-path=' + str(VALROOT / 'usr/lib/debug'),
                              '--callgrind-out-file=' + str(profile), *cmd]
                checked(instrument, cwd=root, env=env)
                summary = re_summary(profile)
                if image.read_bytes() != outputs[arm]:
                    raise RuntimeError(f'{kind} instrumentation changed output')
                row[arm] = dict(instructions=summary, wall_ms=milliseconds, command=list(map(str, cmd)))
            rows.append(row)
        ratio = statistics.median(r['candidate']['instructions'] / r['control']['instructions'] for r in rows)
        result['cases'].append(dict(case=kind, paired=rows, output_sha256=hashlib.sha256(outputs['control']).hexdigest(),
                                    instruction_ratio=ratio, strict_budget_pass=ratio <= 1.01))
        save()
    if 'sparse' in args.cases:
        sparse = []
        for pair in range(3):
            row = dict(pair=pair)
            for arm in (['control', 'candidate'] if pair % 2 == 0 else ['candidate', 'control']):
                quiet_host(root, not args.instructions_only)
                directory = root / arm
                cmd, image, sparse_env = sparse_prepare(drivers[arm, 'macho'], root, directory, env)
                quiet_host(root, not args.instructions_only)
                if args.instructions_only:
                    stderr = checked(cmd, cwd=root, env=sparse_env).stderr
                    milliseconds = None
                else:
                    milliseconds, code, drained, stderr = bench_exec.run(list(map(str, cmd)), cwd=root, environment=sparse_env)
                    if code or not drained:
                        raise RuntimeError(f'sparse {arm}: {stderr}')
                inspect_patch(image, 42)
                patched = bool(re.search(r'(?m)^bald:\s+patch-link:', stderr))
                if not patched:
                    raise RuntimeError(f'{arm} sparse proof declined: {stderr}')
                profile = root / f'sparse-{pair}-{arm}.callgrind'
                prefix = [args.valgrind, '--tool=callgrind', '--quiet', '--cache-sim=no', '--branch-sim=no',
                          '--extra-debuginfo-path=' + str(VALROOT / 'usr/lib/debug')]
                warm = [*prefix, '--callgrind-out-file=' + str(root / 'sparse-warm.callgrind')]
                cmd, image, sparse_env = sparse_prepare(drivers[arm, 'macho'], root, directory, env, warm)
                instrument = [*prefix, '--callgrind-out-file=' + str(profile), *cmd]
                measured = checked(instrument, cwd=root, env=sparse_env)
                inspect_patch(image, 42)
                instrumented_patched = bool(re.search(r'(?m)^bald:\s+patch-link:', measured.stderr))
                if not instrumented_patched:
                    raise RuntimeError(f'instrumented {arm} sparse proof declined: {measured.stderr}')
                row[arm] = dict(instructions=re_summary(profile), wall_ms=milliseconds, patch_link=patched,
                                instrumented_patch_link=instrumented_patched, return_value_verified=42,
                                command=list(map(str, cmd)), stderr=stderr)
            sparse.append(row)
        result['sparse_macho'] = dict(paired=sparse, comparison='both baseline and candidate accept native and instrumented sparse patches',
                                    instruction_ratio=statistics.median(
                                        x['candidate']['instructions'] / x['control']['instructions'] for x in sparse))
        result['sparse_macho']['strict_budget_pass'] = result['sparse_macho']['instruction_ratio'] <= 1.01
    if any(sha(path) != result['binaries'][arm]['sha256'] for arm, path in arms.items()):
        raise RuntimeError('measured binaries changed')
    if fixtures != {p.name: sha(p) for p in root.glob('*.o')}:
        raise RuntimeError('fixtures changed')
    save()
    print(json.dumps(result, indent=2))
    raise SystemExit(any(not x['strict_budget_pass'] for x in result['cases'])
                     or not result.get('sparse_macho', {'strict_budget_pass': True})['strict_budget_pass'])

def re_summary(path):
    for line in path.read_text().splitlines():
        if line.startswith('summary:'):
            return int(line.split()[1])
    raise RuntimeError(f'no instruction summary: {path}')

if __name__ == '__main__':
    main()
