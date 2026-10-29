#!/usr/bin/env python3
"""Matched Callgrind controls for F1302/F1303/F1305/F1306 on shipping binaries."""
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
from correctness_pe_image import Pe


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=30)
    parser.add_argument('--pairs', type=int, default=3)
    parser.add_argument('--frontend', choices=['native', 'universal', 'all'], default='all')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    (root / 'harness.py').write_bytes(Path(__file__).read_bytes())
    os.sched_setaffinity(0, {args.cpu})
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=180)
        assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result

    def source(name, text, target):
        path = root / (name + '.c')
        path.write_text(text)
        obj = path.with_suffix('.o')
        run(['clang', '-target', target, '-O1', '-c', path, '-o', obj])
        return obj

    ordinary_pe = source('pe', 'int entry(void){return 42;}', 'x86_64-pc-windows-msvc')
    wide_pe = source('pe-wide', ''.join(f'extern char abs{i};\n' for i in range(64)) +
                     'void *volatile pointers[]={' + ','.join(f'&abs{i}' for i in range(64)) +
                     '}; int entry(void){return pointers[0]==pointers[63];}', 'x86_64-pc-windows-msvc')
    repeated = [source('wasm-repeat-' + str(i),
                       f'extern int ext(int); void *p{i}(void){{return ext;}}', 'wasm32')
                for i in range(32)]
    repeated.append(source('wasm-main', 'void *p0(void); void *p31(void); '
                           'int run(void){return p0()==p31();}', 'wasm32'))
    distinct = source('wasm-distinct', ''.join(f'extern int f{i}(int);\n' for i in range(64)) +
                      'int (*volatile pointers[])(int)={' + ','.join(f'f{i}' for i in range(64)) +
                      '}; int run(void){return pointers[63](1);}', 'wasm32')
    ordinary_macho = source('macho-ordinary', 'int data=7; int answer(void){return data;}',
                            'arm64-apple-macos13')
    got = source('macho-got', ''.join(f'extern int x{i}; int *p{i}(void){{return &x{i};}}\n'
                                     for i in range(64)), 'arm64-apple-macos13')
    pf = ['-m', 'i386pep', '--entry=entry', '--subsystem=console', '--no-insert-timestamp']
    wf = ['--no-entry', '--allow-undefined', '--export=run', '--export-table', '--no-gc-sections']
    mf = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib',
          '-undefined', 'dynamic_lookup', '-no_uuid']
    cases = [
        ('pe-ordinary', 'ld', 'bald-pe', [ordinary_pe], pf),
        ('pe-wide64', 'ld', 'bald-pe', [wide_pe],
         [*pf, *[f'--defsym=abs{i}={0x140003000+i*8:#x}' for i in range(64)]]),
        ('wasm-repeated32', 'wasm-ld', 'bald-wasm', repeated, wf),
        ('wasm-distinct64', 'wasm-ld', 'bald-wasm', [distinct], wf),
        ('macho-ordinary', 'ld64.lld', 'bald-macho', [ordinary_macho], mf),
        ('macho-rename64', 'ld64.lld', 'bald-macho', [got],
         [*mf, '-rename_section', '__DATA', '__got', '__RENAMED', '__pointers']),
        ('macho-promoted64', 'ld64.lld', 'bald-macho', [got],
         [*mf, '-rename_section', '__DATA_CONST', '__got', '__IGNORED', '__got']),
        ('macho-slop64', 'ld64.lld', 'bald-macho', [got], [*mf, '--slop_scale=2']),
    ]
    report = {'status': 'running', 'counter': 'Callgrind Ir (simulated instructions)',
              'cpu': args.cpu, 'pairs': args.pairs, 'strict_limit_percent': 1,
              'harness_sha256': digest(__file__), 'manifests': {}, 'rows': [],
              'note': 'Hardware perf is unavailable on this host (perf_event_paranoid=4). '
                      'Historical shipping12 hardware counts remain separate evidence.',
              'fixtures': {p.name: digest(p) for p in root.iterdir() if p.is_file()}}
    for arm in ['baseline', 'candidate']:
        manifest_path = getattr(args, arm + '_manifest').resolve()
        manifest = json.loads(manifest_path.read_text())
        for name, metadata in manifest['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == metadata['sha256']
        report['manifests'][arm] = {'path': str(manifest_path), 'sha256': digest(manifest_path),
                                   'data': manifest}
        folder = root / arm
        folder.mkdir()
        for binary in ['bald', 'bald-pe', 'bald-wasm', 'bald-macho']:
            (folder / binary).symlink_to(getattr(args, arm).resolve() / binary)
    rng = random.Random(1302130313051306)
    frontends = ['native', 'universal'] if args.frontend == 'all' else [args.frontend]
    for frontend in frontends:
        for name, flavor, native, objects, flags in cases:
            cell = root / (frontend + '-' + name)
            cell.mkdir()
            counts = {arm: [] for arm in ['baseline', 'candidate']}
            commands = {}
            facts = {}
            for arm in counts:
                # Driver personality depends on argv[0], so keep the exact flavor.
                folder = cell / arm
                folder.mkdir()
                alias = folder / flavor
                alias.symlink_to(root / arm / (native if frontend == 'native' else 'bald'))
                process = [] if flavor == 'wasm-ld' else ['--no-fork']
                commands[arm] = [alias, *process, '--threads=1', *flags, *objects,
                                 '-o', cell / 'image']
                run(commands[arm])
                image = cell / 'image'
                if flavor == 'wasm-ld':
                    js = '''const fs=require('fs');let m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
let env=new Proxy({},{get:(o,k)=>x=>x+7});let i=new WebAssembly.Instance(m,{env});
console.log(JSON.stringify({run:i.exports.run(),table:i.exports.__indirect_function_table.length}));'''
                    facts[arm] = json.loads(run(['node', '-e', js, image]).stdout)
                    assert facts[arm]['run'] == (1 if name == 'wasm-repeated32' else 8)
                    assert facts[arm]['table'] == (2 if name == 'wasm-repeated32' else 65)
                elif flavor == 'ld64.lld':
                    sections = macho(image)['sections']
                    owner = ('__RENAMED', '__pointers') if name == 'macho-rename64' else ('__DATA_CONST', '__got')
                    if name != 'macho-ordinary':
                        assert sections[owner][1] == 64 * 8
                    facts[arm] = {','.join(key): row[1] for key, row in sections.items()}
                else:
                    pe = Pe(image)
                    assert pe.bits == 64
                    if name == 'pe-wide64':
                        data = pe.sections[b'.data'][1]
                        assert [pe.integer(data + 8 * i) for i in range(64)] == [0x140003000 + i * 8 for i in range(64)]
                    facts[arm] = {'bits': pe.bits, 'image_base': pe.base}
            assert facts['baseline'] == facts['candidate']
            for pair in range(args.pairs):
                order = list(counts)
                rng.shuffle(order)
                for arm in order:
                    counter = cell / f'{pair}-{arm}.callgrind'
                    result = run(['valgrind', '--tool=callgrind', '--collect-jumps=no',
                                  '--callgrind-out-file=' + str(counter), *commands[arm]])
                    (cell / f'{pair}-{arm}.stderr').write_bytes(result.stderr)
                    count = int(re.search(r'^summary: (\d+)$', counter.read_text(), re.M)[1])
                    assert count > 0
                    counts[arm].append(count)
            medians = {arm: statistics.median(values) for arm, values in counts.items()}
            passed = 100 * medians['candidate'] < 101 * medians['baseline']
            row = {'frontend': frontend, 'case': name, 'counts': counts, 'medians': medians,
                   'percent_change': 100 * (medians['candidate'] / medians['baseline'] - 1),
                   'passed': passed, 'facts': facts,
                   'commands': {arm: list(map(str, cmd)) for arm, cmd in commands.items()}}
            report['rows'].append(row)
            print(frontend, name, row['percent_change'], passed, flush=True)
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    for arm, metadata in report['manifests'].items():
        for name, binary in metadata['data']['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == binary['sha256']
    assert digest(__file__) == report['harness_sha256']
    report['status'] = 'passed' if all(row['passed'] for row in report['rows']) else 'failed'
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['status'] == 'passed' else 1)


if __name__ == '__main__':
    main()
