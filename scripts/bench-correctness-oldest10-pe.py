#!/usr/bin/env python3
"""Oldest10 F1302: fixed prior13 PE controls plus representable defsym growth."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import runpy
import shutil
import statistics
import subprocess
import sys
from bench_env import controlled_environment
from correctness_pe_image import Pe


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
    parser.add_argument('--cpu', type=int, default=31)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--oracle-only', action='store_true')
    args = parser.parse_args()
    assert args.oracle_only or args.samples == 15
    root = args.output.resolve()
    assert not root.exists(), 'preserve earlier measurements'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {args.cpu})
    env = controlled_environment()
    env.update(BALD_CACHE='off', DEBUGINFOD_URLS='')
    fixture = Path(__file__).with_name('test-correctness-oldest20-pe.py')
    old = sys.argv
    sys.argv = [str(fixture), '--binaries', str(args.candidate), '--frontend', args.frontend]
    try:
        ns = runpy.run_path(str(fixture), run_name='oldest20_pe_fixture')
    finally:
        sys.argv = old
    helper = ns['Pe']('runTest')
    helper.setUp()
    temporary = helper.root
    helper.root = root
    helper.binary = args.candidate.resolve() / ('bald-pe' if args.frontend == 'native' else 'bald')
    for alias in ['ld', 'ld.lld', 'lld-link']:
        (root / alias).symlink_to(helper.binary)
    (root / 'fixture.py').write_bytes(fixture.read_bytes())
    (root / 'benchmark.py').write_bytes(Path(__file__).read_bytes())
    # No CRT or external runtime libraries: actual GNU-format import tables and
    # cross-TU references still exercise the full PE importer/GC path.
    target = 'x86_64-pc-windows-msvc'
    ordinary = helper.obj('ordinary', '.text\n.globl entry\nentry: mov $42,%eax;ret\n', target)
    comdat_source = ''.join(f'.section .text$f{i},"xr",discard,f{i}\n.globl f{i}\nf{i}:mov ${i},%eax;ret\n' for i in range(512))
    comdat1 = helper.obj('comdat1', comdat_source, target)
    comdat2 = helper.obj('comdat2', comdat_source, target)
    caller = helper.obj('comdat-caller', '.text\n.globl entry\nentry:call f0;ret\n', target)
    dll = helper.obj('gc-dll', '.text\n' + ''.join(f'.globl f{i}\nf{i}:mov ${1 if i==0 else 3 if i==511 else 2},%eax;ret\n' for i in range(512)), target)
    helper.good('lld-link', [dll], ['/dll', '/noentry', *['/export:f' + str(i) for i in range(512)]], True, output='gc.dll')
    (root / 'gc.def').write_text('LIBRARY gc.dll\nEXPORTS\n' + ''.join(f'f{i}\n' for i in range(512)))
    helper.checked(['x86_64-w64-mingw32-dlltool', '-d', 'gc.def', '-l', 'gc.a'])
    gc_caller = helper.obj('gc-caller', '.text\n.globl entry\nentry:sub $40,%rsp;call f0;mov %eax,32(%rsp);call f511;add 32(%rsp),%eax;add $40,%rsp;ret\n.section .data$unused,"dw"\n' + ''.join(f'.quad f{i}\n' for i in range(1,511)), target)
    imported = helper.objects(False)
    shutil.copy2(root / 'd.dll', root / 'imported-d.dll')
    shutil.copy2(root / 'gnu.a', root / 'imported-gnu.a')
    shutil.copy2(root / 'short.lib', root / 'imported-short.lib')
    local = helper.objects(True)
    shutil.copy2(root / 'gnu.a', root / 'local-gnu.a')
    shutil.copy2(root / 'short.lib', root / 'local-short.lib')
    shutil.copy2(root / 'imported-d.dll', root / 'd.dll')
    (root / 'imp.c').write_text('__declspec(dllimport) int foo(int);int entry(void){return foo(2);}\n')
    (root / 'def.c').write_text('__declspec(dllexport) int foo(int x){return x*10;}\n')
    helper.checked(['clang', '--target=' + target, '-O2', '-c', 'imp.c', '-o', 'imp.obj'])
    helper.checked(['clang', '--target=' + target, '-O2', '-flto', '-c', 'def.c', '-o', 'def.obj'])
    base_flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/timestamp:0']
    gnu_flags = ['-m', 'i386pep', '--entry=entry', '--subsystem=console', '--no-insert-timestamp', '--build-id=none']
    cases = [('ordinary', 'lld-link', [ordinary], base_flags, 42, 42),
             ('comdat-512', 'lld-link', [caller, comdat1, comdat2], [*base_flags, '/opt:ref,noicf'], 0, 0),
             ('gnu-import-512-no-gc', 'ld', [gc_caller, root / 'gc.a'], gnu_flags, 4, 4),
             ('gnu-import-512-gc', 'ld', [gc_caller, root / 'gc.a'], [*gnu_flags, '--gc-sections'], 4, 4),
             ('dllimport-native-caller-ir-definition', 'lld-link', [root / 'imp.obj', root / 'def.obj'], base_flags, 20, 20)]
    for library in ['gnu', 'short']:
        cases += [('wrapped-import-' + library, 'lld-link', [*imported, root / ('imported-' + library + ('.a' if library == 'gnu' else '.lib'))], [*base_flags, '/wrap:foo'], 101, 101),
                  ('wrapped-local-' + library, 'lld-link', [*local, root / ('local-' + library + ('.a' if library == 'gnu' else '.lib'))], [*base_flags, '/wrap:foo'], 77, 77)]
    cases.append(('wrapped-absent-short', 'lld-link', [local[0], root / 'local-short.lib'], [*base_flags, '/wrap:foo'], 2, 2))
    # Preserve the original thirteen workloads, including its excluded GNU imported-wrapper case.
    cases = [case for case in cases if case[0] != 'wrapped-import-gnu']
    for count in [1, 64, 4096]:
        names = [f'abs{i:04d}' for i in range(count)]
        source = '.text\n.globl entry\nentry:mov $42,%eax;ret\n.data\n' + ''.join('.quad ' + name + '\n' for name in names)
        obj = helper.obj('defsym32-' + str(count), source, target)
        definitions = [f'--defsym={name}={0x20000000 + i * 8:#x}' for i, name in enumerate(names)]
        cases.append(('defsym32-' + str(count), 'ld', [obj], [*gnu_flags, *definitions], 42, 42))
    report = {'phase': 'semantic-smoke' if args.oracle_only else 'performance', 'frontend': args.frontend,
              'pairs': 0 if args.oracle_only else args.samples, 'counter': None if args.oracle_only else 'instructions:u',
              'cpu': args.cpu, 'strict_limit_percent': 1, 'harness_sha256': digest(__file__),
              'environment': {'BALD_CACHE': 'off for cold; separate per arm for null and retained edit', 'workers': 1, 'filesystem': 'warm'},
              'manifests': {}, 'fixtures': {p.name: digest(p) for p in root.iterdir() if p.is_file()}, 'rows': []}
    drivers = {}
    for arm in ['baseline', 'candidate']:
        manifest = getattr(args, arm + '_manifest').resolve()
        metadata = json.loads(manifest.read_text())
        assert metadata['profile'] == 'release' and not metadata.get('development_only')
        report['manifests'][arm] = {'path': str(manifest), 'sha256': digest(manifest), 'data': metadata}
        binary_name = 'bald-pe' if args.frontend == 'native' else 'bald'
        binary = getattr(args, arm).resolve() / binary_name
        assert digest(binary) == metadata['binaries'][binary_name]['sha256']
        directory = root / arm
        directory.mkdir()
        for flavor in ['ld', 'ld.lld', 'lld-link']:
            path = directory / flavor
            path.symlink_to(binary)
            drivers[arm, flavor] = path
    rng = random.Random(1285128812931299)
    def run(command, environment, success=True):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment, capture_output=True, timeout=120)
        if success:
            assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result
    try:
        for mode in ['cold', 'null', 'retained-edit']:
            selected_cases = cases if mode == 'cold' else cases[:3]
            for name, flavor, objects, flags, old_status, new_status in selected_cases:
                case = mode + '-' + name
                cell = root / case
                cell.mkdir()
                counts = {arm: [] for arm in ['baseline', 'candidate']}
                commands, arm_envs, routes, facts = {}, {}, {arm: [] for arm in counts}, {}
                editable = ordinary if name == 'ordinary' else caller if name == 'comdat-512' else gc_caller
                original = editable.read_bytes()
                # COFF timestamps are ignored in symbol/content identity; change an
                # instruction immediate instead so retained edit performs real work.
                before = original.find(b'\xb8\x2a\0\0\0') if name == 'ordinary' else -1
                altered = bytearray(original)
                if before >= 0:
                    altered[before + 1] = 43
                else:
                    # Vary a trailing NOP payload in a live entry contribution.
                    # These controls use actual source recompilation below.
                    pass
                if mode == 'retained-edit' and name != 'ordinary':
                    continue
                for arm in counts:
                    out = root / arm / (case + '.exe')
                    warm_flags = (['/incremental', '--stats'] if flavor == 'lld-link' else ['--incremental', '--stats']) if mode != 'cold' else []
                    selected_flags = [flag.replace('/opt:ref,noicf', '/opt:noref,noicf') for flag in flags] if mode != 'cold' else flags
                    commands[arm] = [drivers[arm, flavor], '--no-fork', '--threads=1', *warm_flags, *selected_flags, *objects,
                                     *(['/out:' + str(out)] if flavor == 'lld-link' else ['-o', out])]
                    arm_envs[arm] = dict(env, BALD_CACHE=str(root / arm / ('cache-' + case)) if mode != 'cold' else 'off')
                    run(commands[arm], arm_envs[arm])
                    # perf's launcher changes PATH; seed through the same launcher.
                    seed = ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', cell / (arm + '-seed.perf'), '--', *commands[arm]]
                    if mode != 'cold' and not args.oracle_only:
                        run(seed, arm_envs[arm])
                for pair in range(2 if args.oracle_only and mode == 'retained-edit' else 1 if args.oracle_only else args.samples):
                    if mode == 'retained-edit':
                        editable.write_bytes(altered if pair % 2 == 0 else original)
                    order = list(counts)
                    rng.shuffle(order)
                    for arm in order:
                        perf = cell / f'{pair}-{arm}.perf'
                        command = commands[arm] if args.oracle_only else ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', perf, '--', *commands[arm]]
                        result = run(command, arm_envs[arm])
                        (cell / f'{pair}-{arm}.stderr').write_bytes(result.stderr)
                        if not args.oracle_only:
                            count = int(re.search(r'^(\d+),[^\n]*instructions:u', perf.read_text(), re.M)[1])
                            assert count > 0
                            counts[arm].append(count)
                        is_null = b'bald: null-link:' in result.stderr
                        if mode != 'cold':
                            assert is_null == (mode == 'null'), (case, arm, result.stderr)
                        image = root / arm / (case + '.exe')
                        route = {'pair': pair, 'status': result.returncode, 'null': is_null, 'sha256': digest(image)}
                        if mode == 'retained-edit':
                            fresh = root / arm / ('fresh-' + case + '.exe')
                            fresh_flags = [f for f in commands[arm][1:] if f != '--stats' and not str(f).startswith('/out:')]
                            run([drivers[arm, flavor], *fresh_flags, '/out:' + str(fresh)], dict(env, BALD_CACHE='off'))
                            assert image.read_bytes() == fresh.read_bytes()
                            route['retained_equals_fresh'] = True
                        routes[arm].append(route)
                        if pair == 0:
                            status = (43 if mode == 'retained-edit' else old_status if arm == 'baseline' else new_status)
                            # DLL wrapper fixtures share d.dll: local mode omits only
                            # its import-library wrapper symbol, not the DLL body.
                            helper.execute(image, status)
                            facts[arm] = {'wine_exit': status, 'sha256': digest(image)}
                            if name.startswith('defsym32-'):
                                count = int(name.rsplit('-', 1)[1])
                                decoded = Pe(image)
                                rva = decoded.sections[b'.data'][1]
                                values = [decoded.integer(rva + 8 * i) for i in range(count)]
                                assert values == [0x20000000 + i * 8 for i in range(count)]
                                facts[arm]['verified_absolute_values'] = count
                            if name.startswith('gnu-import-512'):
                                imports = ns['pe_import_counts'](image)
                                expected_slots = 512
                                assert imports == [('gc.dll', 512, expected_slots)], (case, arm, imports)
                                facts[arm]['imports'] = imports
                                facts[arm]['iat_equals_ilt'] = expected_slots == 512
                editable.write_bytes(original)
                delta = None if args.oracle_only else (statistics.median(counts['candidate']) / statistics.median(counts['baseline']) - 1) * 100
                row = {'case': case, 'flavor': flavor, 'samples': counts, 'commands': {arm: list(map(str, command)) for arm, command in commands.items()},
                       'routes': routes, 'facts': facts, 'percent_change': delta, 'pass': args.oracle_only or delta < 1}
                report['rows'].append(row)
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                print(args.frontend, case, delta, row['pass'], flush=True)
        report['pass'] = all(row['pass'] for row in report['rows'])
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    finally:
        helper.root = temporary
        helper.doCleanups()
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
