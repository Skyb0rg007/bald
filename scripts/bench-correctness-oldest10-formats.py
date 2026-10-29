#!/usr/bin/env python3
"""Matched shipping instruction controls for oldest10 Wasm/Mach-O repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
from bench_env import controlled_environment
from correctness_completion_support import macho
from reference_lld import reference_lld


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
    parser.add_argument('--cpu', type=int, default=30)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cases')
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve earlier attempts'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {args.cpu})
    environment = controlled_environment()
    environment['BALD_CACHE'] = 'off'

    def run(command, env=None):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env or environment,
                                capture_output=True, timeout=120)
        assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result

    def source(name, text, target):
        path = root / (name + '.c')
        path.write_text(text)
        output = path.with_suffix('.o')
        run(['clang', '-target', target, '-O1', '-c', path, '-o', output])
        return output

    wasm = source('ordinary', 'int run(void){return 42;}', 'wasm32')
    defined = source('defined-table', ''.join(f'int f{i}(int x){{return x+{i};}}\n' for i in range(256)) +
                     'int (*volatile pointers[])(int)={' + ','.join(f'f{i}' for i in range(256)) +
                     '}; int run(void){return pointers[255](1);}', 'wasm32')
    def aliases(count, shared, name_size=None):
        attrs = '__attribute__((import_module("m"),import_name("x"))) ' if shared else ''
        names = [f'imported_function_{i:04}' for i in range(count)]
        if name_size:
            names = [name + 'x' * (name_size - len(name)) for name in names]
        return source(('shared' if shared else 'distinct') + str(count),
                      ''.join(attrs + 'int ' + name + '(int);\n' for name in names) +
                      'int (*volatile pointers[])(int)={' + ','.join(names) +
                      '}; int run(void){return pointers[0](1)+pointers[' + str(count - 1) + '](2);}', 'wasm32')
    shared = aliases(128, True)
    distinct = aliases(256, False)
    long_shared = aliases(64, True, 1024)
    long_symbols = [line.split()[-1] for line in run(['llvm-nm', '--undefined-only', long_shared]).stdout.decode().splitlines() if line.split()]
    assert len(long_symbols) == 64 and all(len(name) == 1024 for name in long_symbols)
    repeated = [source('repeat' + str(i), 'extern int ext(int); void *p' + str(i) + '(void){return ext;}', 'wasm32')
                for i in range(64)]
    repeated.append(source('repeat-main', 'void *p0(void); void *p63(void); int run(void){return p0()==p63();}', 'wasm32'))
    arm = source('arm', 'extern int ext; int *address(void){return &ext;}', 'arm64-apple-macos13')
    x86 = source('x86', 'extern int ext; int *address(void){return &ext;}', 'x86_64-apple-macos13')
    ordinary_arm = source('arm-ordinary', 'int data=7; int answer(void){return data;}', 'arm64-apple-macos13')
    many = source('arm-many', ''.join(f'extern int external_{i}; int *p{i}(void){{return &external_{i};}}\n' for i in range(256)), 'arm64-apple-macos13')
    wf = ['--no-entry', '--allow-undefined', '--export=run', '--export-table']
    def mf(arch, flags=()):
        return ['-arch', arch, '-platform_version', 'macos', '13', '13', '-dylib',
                '-undefined', 'dynamic_lookup', '-no_uuid', *flags]
    cases = [('wasm-ordinary', 'wasm-ld', [wasm], wf, 42, False),
             ('wasm-defined-table256', 'wasm-ld', [defined], wf, 256, False),
             ('wasm-distinct-imports256', 'wasm-ld', [distinct], wf, 17, False),
             ('wasm-shared-import128', 'wasm-ld', [shared], wf, 17, False),
             ('wasm-repeated-import64', 'wasm-ld', repeated, [*wf, '--no-gc-sections'], 1, False),
             ('wasm-ordinary-null', 'wasm-ld', [wasm], wf, 42, True),
             ('wasm-shared-import-null', 'wasm-ld', [shared], wf, 17, True),
             ('macho-ordinary', 'ld64.lld', [ordinary_arm], mf('arm64'), None, False),
             ('macho-arm-got', 'ld64.lld', [arm], mf('arm64'), None, False),
             ('macho-x86-got', 'ld64.lld', [x86], mf('x86_64'), None, False),
             ('macho-got-growth256', 'ld64.lld', [many], mf('arm64'), None, False),
             ('macho-rename-got', 'ld64.lld', [arm], mf('arm64', ['-rename_section', '__DATA', '__got', '__RENAMED', '__pointers']), None, False),
             ('macho-promoted-name-ignored', 'ld64.lld', [arm], mf('arm64', ['-rename_section', '__DATA_CONST', '__got', '__IGNORED', '__got']), None, False),
             ('macho-ordinary-null', 'ld64.lld', [ordinary_arm], mf('arm64'), None, True),
             ('macho-got-null', 'ld64.lld', [arm], mf('arm64'), None, True),
             ('wasm-long-shared-import64', 'wasm-ld', [long_shared], wf, 17, False)]
    if args.cases:
        selected = set(args.cases.split(','))
        cases = [case for case in cases if case[0] in selected]
        assert {case[0] for case in cases} == selected
    report = {'phase': 'performance', 'counter': 'instructions:u', 'pairs': args.samples, 'cpu': args.cpu,
              'frontend': args.frontend, 'strict_limit_percent': 1,
              'environment': {'boundary': 'bench_env.controlled_environment', 'workers': 1,
                              'BALD_CACHE': 'off except explicit null-link controls', 'filesystem': 'warm'},
              'harness_sha256': digest(Path(__file__)), 'rows': [], 'manifests': {},
              'long_name_growth': {'undefined_symbols': len(long_symbols), 'symbol_bytes_each': 1024,
                                   'shared_import': ['m', 'x'], 'membership': 'all 64 live via volatile pointer array'},
              'references': {flavor: run([reference_lld(flavor), '--version']).stdout.decode() for flavor in ['wasm-ld', 'ld64.lld']},
              'inputs': {path.name: digest(path) for path in root.iterdir() if path.is_file()}}
    drivers = {}
    for arm, folder in [('baseline', 'base'), ('candidate', 'cand')]:
        path = getattr(args, arm + '_manifest').resolve()
        manifest = json.loads(path.read_text())
        assert manifest['profile'] == 'release'
        for name, binary in manifest['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == binary['sha256']
        report['manifests'][arm] = {'path': str(path), 'sha256': digest(path), 'data': manifest}
        (root / folder).mkdir()
        for flavor, binary in [('wasm-ld', 'bald-wasm'), ('ld64.lld', 'bald-macho')]:
            driver = root / folder / flavor
            driver.symlink_to(getattr(args, arm).resolve() / ('bald' if args.frontend == 'universal' else binary))
            drivers[arm, flavor] = driver

    def facts(image, flavor):
        if flavor == 'wasm-ld':
            code = '''const fs=require('fs');let m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
let env=new Proxy({},{get:(o,k)=>x=>x+7});let i=new WebAssembly.Instance(m,{env:env,m:{x:x=>x+7}});
console.log(JSON.stringify({run:i.exports.run(),table:i.exports.__indirect_function_table.length,
imports:WebAssembly.Module.imports(m).filter(x=>x.kind==='function')}));'''
            return json.loads(run(['node', '-e', code, image]).stdout)
        data = macho(image)
        owners = {','.join(name): {'size': row[1], 'flags': row[2] & 0xff}
                  for name, row in data['sections'].items() if row[2] & 0xff == 6}
        exports = sorted(name for name, row in data['symbols'].items() if row[0] & 0xe == 0xe and row[0] & 1 and not name.startswith('__mh_'))
        return {'pointer_sections': owners, 'exports': exports}

    rng = random.Random(130313051306)
    for case, flavor, objects, flags, expected_run, cached in cases:
        oracle = root / 'oracle'
        reference_command = [reference_lld(flavor), *flags, *objects, '-o', oracle]
        run(reference_command)
        expected = facts(oracle, flavor)
        if expected_run is not None:
            assert expected['run'] == expected_run
        counts = {arm: [] for arm in ['baseline', 'candidate']}
        commands, observed, routes = {}, {}, {}
        orders = [['baseline', 'candidate'] if i % 2 == 0 else ['candidate', 'baseline']
                  for i in range(args.samples)]
        rng.shuffle(orders)
        for pair, order in enumerate(orders):
            for arm in order:
                output = drivers[arm, flavor].parent / (case + '.image')
                env = dict(environment, BALD_CACHE=str(drivers[arm, flavor].parent / ('cache-' + case)) if cached else 'off')
                options = (['--no-fork'] if flavor == 'ld64.lld' else []) + ['--threads=1']
                if cached:
                    options += ['--incremental', '--stats']
                command = [drivers[arm, flavor], *options, *flags, *objects, '-o', output]
                if pair == 0:
                    if cached:
                        # perf's launcher changes PATH, part of the reuse proof.
                        # Seed through that same launcher before measuring null.
                        for seed in range(2):
                            prefix = root / f'{case}-{arm}-seed{seed}'
                            result = run(['perf', 'stat', '-x,', '-e', 'instructions:u',
                                          '-o', str(prefix) + '.perf', '--', *command], env)
                            Path(str(prefix) + '.stderr').write_bytes(result.stderr)
                    else:
                        run(command, env)
                log = root / f'{case}-{pair}-{arm}.perf'
                result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command], env)
                (root / f'{case}-{pair}-{arm}.stderr').write_bytes(result.stderr)
                count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                assert count > 0
                if cached:
                    assert b'null-link' in result.stderr, (case, arm, result.stderr)
                counts[arm].append(count)
                if pair == 0:
                    observed[arm] = facts(output, flavor)
                    routes[arm] = result.stderr.decode(errors='replace')
                    if arm == 'candidate':
                        # Incremental tables contain reserved capacity. Function
                        # results and import identity remain oracle-exact.
                        actual, oracle_facts = dict(observed[arm]), dict(expected)
                        if cached and flavor == 'wasm-ld':
                            actual.pop('table'); oracle_facts.pop('table')
                        if cached and flavor == 'ld64.lld':
                            # Incremental Mach-O reserves zeroed GOT capacity,
                            # even when the ordinary input needs no pointer.
                            sections = macho(output)['sections']
                            for name, item in actual['pointer_sections'].items():
                                prefix = oracle_facts['pointer_sections'].get(name, {}).get('size', 0)
                                row = sections[tuple(name.split(','))]
                                assert item['size'] >= prefix
                                assert row[3][prefix:] == bytes(item['size'] - prefix)
                                if prefix == 0:
                                    assert name == '__DATA_CONST,__got'
                            actual['pointer_sections'] = sorted(name for name in actual['pointer_sections']
                                                               if name in oracle_facts['pointer_sections'])
                            oracle_facts['pointer_sections'] = sorted(oracle_facts['pointer_sections'])
                        assert actual == oracle_facts, (case, expected, observed[arm])
                commands[arm] = list(map(str, command))
        medians = {arm: statistics.median(samples) for arm, samples in counts.items()}
        change = (medians['candidate'] / medians['baseline'] - 1) * 100
        report['rows'].append({'case': case, 'flavor': flavor, 'cached': cached, 'samples': counts, 'medians': medians,
                               'percent_change': change, 'pass': medians['candidate'] * 100 < medians['baseline'] * 101,
                               'pair_order': orders,
                               'reference_command': list(map(str, reference_command)), 'reference_facts': expected,
                               'arm_facts': observed, 'routes': routes, 'commands': commands})
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(case, f'{change:+.4f}%', flush=True)
    report['pass'] = all(row['pass'] for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
