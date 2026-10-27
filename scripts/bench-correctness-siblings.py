#!/usr/bin/env python3
"""Focused shipping-binary correctness guard; not the production 348-cell grid.

Uses one immutable chain corpus for both arms, alternating sample order, Linux
user-space retired instructions (perf), and separately timed direct links. 'cold' disables Bald's
reuse cache but keeps filesystem pages warm. 'null' preserves a separately
primed cache for each binary and validates the actual route from --stats.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import struct
import subprocess
import time

from bench_env import controlled_environment


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            value.update(chunk)
    return value.hexdigest()


def comparison_digest(path):
    data = bytearray(path.read_bytes())
    if data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', data, 18)[0] == 62:
        offset = struct.unpack_from('<Q', data, 32)[0]
        stride, count = struct.unpack_from('<HH', data, 54)
        for index in range(count):
            header = offset + index*stride
            if struct.unpack_from('<I', data, header)[0] == 0x6474e551:
                alignment = struct.unpack_from('<Q', data, header+48)[0]
                if alignment not in (0, 16):
                    raise RuntimeError(f'unexpected GNU_STACK alignment {alignment}')
                struct.pack_into('<Q', data, header+48, 0)
    return hashlib.sha256(data).hexdigest()


def checked(command, **kwargs):
    result = subprocess.run(list(map(str, command)), capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{command!r}: {result.stderr.decode(errors="replace")}')
    return result


def corpus(root, count):
    configurations = [
        ('elf', 'x86_64-linux-gnu'), ('macho', 'x86_64-apple-macos11'),
        ('pe', 'x86_64-w64-windows-gnu'), ('wasm', 'wasm32-unknown-unknown'),
    ]
    jobs = []
    result = {}
    for name, target in configurations:
        folder = root/name
        folder.mkdir(parents=True, exist_ok=True)
        sources = []
        for index in range(count):
            next_index = index+1
            declaration = f'extern unsigned step{next_index}(unsigned);' if next_index < count else ''
            body = f'step{next_index}(value + val{index})' if next_index < count else f'value + val{index}'
            source = folder/f's{index:04}.c'
            source.write_text(f'{declaration}\nunsigned val{index}=1;\n'
                              f'const char text{index}[]="immutable payload {index}";\n'
                              f'unsigned step{index}(unsigned value){{return {body};}}\n')
            sources.append(source)
        source = folder/'entry.c'
        source.write_text('extern unsigned step0(unsigned); unsigned entry(unsigned value) { return step0(value); }\n')
        sources.append(source)
        for offset in range(0, len(sources), 16):
            batch = sources[offset:offset+16]
            jobs.append((folder, ['clang', '-target', target, '-c', '-O1', '-ffreestanding',
                        '-fno-stack-protector', '-fno-asynchronous-unwind-tables', *[source.name for source in batch]]))
        result[name] = [str(source.with_suffix('.o')) for source in sources]
    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(lambda job: checked(job[1], cwd=job[0]), jobs))
    start = root/'elf'/'start.s'
    start.write_text('.text\n.globl _start\n_start:\nmov $1,%edi\ncall entry\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
    checked(['clang', '-c', start, '-o', start.with_suffix('.o')])
    result['elf'].append(str(start.with_suffix('.o')))
    script = root/'layout.ld'
    script.write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) } /DISCARD/ : { *(.comment) } }\n')
    archive = root/'libempty.a'
    archive.write_bytes(b'!<arch>\n')
    positional = []
    for index in range(8):
        path = root/f'search{index}.ld'
        path.write_text(f'SEARCH_DIR("{root}") INPUT(-lempty)\n')
        positional.append(str(path))
    return result, str(script), positional


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-dir', type=Path, required=True)
    parser.add_argument('--candidate-dir', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--baseline-source', default='unspecified')
    parser.add_argument('--candidate-source', default='unspecified')
    parser.add_argument('--objects', type=int, default=128)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--warmups', type=int, default=3)
    parser.add_argument('--cpu', type=int)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--include-dispatcher', action='store_true')
    parser.add_argument('--cross-cutting-controls', action='store_true', help='also measure response files, YAML records and both PE export producers')
    args = parser.parse_args()
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    objects, script, positional = corpus(args.work/'corpus', args.objects)
    if args.prepare_only:
        return
    arms = {'baseline': args.baseline_dir.resolve(), 'candidate': args.candidate_dir.resolve()}
    cpu = args.cpu if args.cpu is not None else max(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    environment = controlled_environment()
    environment['DEBUGINFOD_URLS'] = ''
    perf = subprocess.run(['perf', 'stat', '-x,', '-e', 'instructions:u', '--', 'true'], capture_output=True)
    use_perf = perf.returncode == 0
    cases = {
        'elf-objects': ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', *objects['elf']]),
        'elf-script': ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', '-T', script, *objects['elf']]),
        'elf-positional-search': ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', *objects['elf'], *positional]),
        'macho-objects': ('bald-macho', ['--no-fork', '--threads=1', '--stats', '-arch', 'x86_64', '-dylib', '-install_name', '/bench', '-platform_version', 'macos', '11', '11', '-no_uuid', *objects['macho']]),
        'pe-objects': ('bald-pe', ['--no-fork', '--threads=1', '--stats', '-m', 'i386pep', '-e', 'entry', '--subsystem', 'console', *objects['pe']]),
        'wasm-objects': ('bald-wasm', ['--threads=1', '--stats', '--no-entry', '--export=entry', *objects['wasm']]),
    }
    if args.cross_cutting_controls:
        response = args.work / 'corpus' / 'ordinary.rsp'
        response.write_text('\n'.join(json.dumps(str(path)) for path in objects['elf']) + '\n')
        cases['elf-response'] = ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', '@'+str(response)])
        stub = args.work / 'corpus' / 'records.tbd'
        stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /bench/stub\nexports:\n' + ''.join(f'  - targets: [ x86_64-macos ]\n    symbols: [ _external{i} ]\n' for i in range(4096)))
        cases['macho-tbd-records'] = ('bald-macho', [*cases['macho-objects'][1], str(stub)])
        exports_source = args.work / 'corpus' / 'exports.s'
        directives = ' '.join(f'-export:pub{i}=step{i}' for i in range(args.objects))
        exports_source.write_text('.section .drectve,"yn"\n.ascii " '+directives+'"\n')
        exports_object = exports_source.with_suffix('.o')
        checked(['clang', '--target=x86_64-w64-windows-gnu', '-c', exports_source, '-o', exports_object])
        cases['pe-gnu-exports'] = ('bald-pe', [*cases['pe-objects'][1], str(exports_object)])
        windows_source = args.work / 'corpus' / 'windows-exports.s'
        windows_source.write_text(exports_source.read_text().replace('-export:', '/EXPORT:'))
        windows_object = windows_source.with_suffix('.o')
        checked(['clang', '--target=x86_64-w64-windows-gnu', '-c', windows_source, '-o', windows_object])
        cases['pe-windows-exports'] = ('bald-pe', [*cases['pe-objects'][1], str(windows_object)])
    if args.include_dispatcher:
        for name, (_, flags) in list(cases.items()):
            flavor = ['-flavor', 'wasm'] if name.startswith('wasm') else ['-flavor', 'darwin'] if name.startswith('macho') else []
            cases['dispatcher-'+name] = ('bald', [*flavor, *flags])
    report = {
        'created_utc': datetime.now(timezone.utc).isoformat(), 'host': platform.platform(),
        'source': {'baseline': args.baseline_source, 'candidate': args.candidate_source},
        'harness_sha256': digest(Path(__file__).resolve()),
        'tools': {tool: checked([tool, '--version']).stdout.decode(errors='replace').splitlines()[0]
                  for tool in ['clang', 'perf', 'node']},
        'cpu': cpu, 'c_objects_per_format': args.objects+1,
        'objects_per_format': {name: len(paths) for name, paths in objects.items()},
        'samples_per_cell': args.samples,
        'metric': 'perf instructions:u and separate direct-process wall_ms' if use_perf else 'subprocess wall_ms (perf unavailable)',
        'limits': ['Synthetic fixed-size chain, no native Apple/Windows execution; no production-grid qualification.',
                   'Filesystem and executable pages are warmed; cold means Bald cache disabled.',
                   'wall_ms times a separate direct pinned link with its own output/cache; concurrent host work may affect timing.',
                   'One linker thread, pinned CPU; default shipping allocator and features.',
                   'Timing and instruction runs use distinct output basenames/caches; each compares bytes across arms.',
                   'Only ELF64/x86-64 PT_GNU_STACK p_align0/16 is normalized for intentional F359; raw per-arm hashes retained.',
                   'ELF null controls request four spare program headers in both arms, matching the new incremental default while preserving equal output policy.'],
        'environment': {key: environment.get(key) for key in ['BALD_CACHE', 'LD_PRELOAD', 'MALLOC_CONF', 'LANG', 'LC_ALL', 'TZ']},
        'binaries': {}, 'input_sha256': {}, 'cells': [], 'schedule': [],
    }
    for arm, directory in arms.items():
        report['binaries'][arm] = {binary: {'path': str(directory/binary), 'sha256': digest(directory/binary)}
            for binary in sorted({case[0] for case in cases.values()})}
    for path in sorted((args.work/'corpus').rglob('*')):
        if path.is_file():
            report['input_sha256'][str(path.relative_to(args.work))] = digest(path)
    def save():
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2)+'\n')
    for name, (binary, flags) in cases.items():
        for route in ['cold', 'null']:
            rows = {arm: [] for arm in arms}
            commands, envs, wall_commands, wall_envs = {}, {}, {}, {}
            for arm, directory in arms.items():
                folder = args.work/name/route/arm
                folder.mkdir(parents=True, exist_ok=True)
                matched_headers = ['--spare-program-headers=4'] if route == 'null' and 'elf-' in name else []
                commands[arm] = [str(directory/binary), *flags, *matched_headers,
                                 *(['--incremental'] if route == 'null' else []), '-o', str(folder/'out')]
                envs[arm] = dict(environment, BALD_CACHE=str(folder/'cache') if route == 'null' else 'off')
                wall_commands[arm] = [*commands[arm][:-1], str(folder/'wall-out')]
                wall_envs[arm] = dict(environment, BALD_CACHE=str(folder/'wall-cache') if route == 'null' else 'off')
                for _ in range(args.warmups+1):
                    checked(wall_commands[arm], env=wall_envs[arm])
                warm_command = []
                if use_perf:
                    warm_command += ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(folder/'perf.csv'), '--']
                warm_command += commands[arm]
                for _ in range(args.warmups+1):
                    checked(warm_command, env=envs[arm])
            for sample in range(args.samples):
                order = ['baseline', 'candidate'] if sample % 2 == 0 else ['candidate', 'baseline']
                report['schedule'].append({'case': name, 'route': route, 'sample': sample, 'order': order})
                for arm in order:
                    folder = args.work/name/route/arm
                    perf_path = folder/'perf.csv'
                    command = []
                    if use_perf:
                        command += ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(perf_path), '--']
                    command += commands[arm]
                    start = time.perf_counter_ns()
                    linked = checked(command, env=envs[arm])
                    elapsed = (time.perf_counter_ns()-start)/1_000_000
                    stderr = linked.stderr.decode(errors='replace')
                    null = re.search(r'(?m)^bald: null-link:\s+[0-9.]+\s+ms\b', stderr) is not None
                    if route == 'null' and not null:
                        raise RuntimeError(f'{name}/{arm}: expected actual null route; got {stderr}')
                    if route == 'cold' and null:
                        raise RuntimeError(f'{name}/{arm}: cache-off unexpectedly null')
                    instructions = None
                    perf_text = perf_path.read_text() if use_perf else ''
                    if use_perf:
                        counters = [line.split(',')[0] for line in perf_text.splitlines() if ',instructions:u,' in line]
                        if len(counters) != 1 or not counters[0].isdigit():
                            raise RuntimeError(f'bad perf counter: {perf_text}')
                        instructions = int(counters[0])
                    wall_start = time.perf_counter_ns()
                    wall_linked = checked(wall_commands[arm], env=wall_envs[arm])
                    wall_elapsed = (time.perf_counter_ns()-wall_start)/1_000_000
                    wall_stderr = wall_linked.stderr.decode(errors='replace')
                    wall_null = re.search(r'(?m)^bald: null-link:\s+[0-9.]+\s+ms\b', wall_stderr) is not None
                    if (route == 'null') != wall_null:
                        raise RuntimeError(f'{name}/{arm}: incorrect direct-wall route: {wall_stderr}')
                    output_hash = digest(folder/'out')
                    rows[arm].append({'sample': sample, 'wall_ms': wall_elapsed, 'perf_launcher_wall_ms': elapsed, 'instructions': instructions,
                                      'output_sha256': output_hash, 'wall_output_sha256': digest(folder/'wall-out'),
                                      'comparison_sha256': comparison_digest(folder/'out'),
                                      'wall_comparison_sha256': comparison_digest(folder/'wall-out'), 'null_route': null, 'wall_null_route': wall_null,
                                      'stderr': stderr, 'wall_stderr': wall_stderr, 'perf_stat': perf_text})
            if any(len({row[key] for row in samples}) != 1 for samples in rows.values()
                   for key in ['output_sha256', 'wall_output_sha256']):
                raise RuntimeError(f'{name}/{route}: a binary produced unstable output bytes')
            hashes = {row['comparison_sha256'] for samples in rows.values() for row in samples}
            if len(hashes) != 1:
                raise RuntimeError(f'{name}/{route}: baseline/candidate outputs differ: {hashes}')
            wall_hashes = {row['wall_comparison_sha256'] for samples in rows.values() for row in samples}
            if len(wall_hashes) != 1:
                raise RuntimeError(f'{name}/{route}: baseline/candidate wall outputs differ: {wall_hashes}')
            if 'elf-' in name:
                for arm in arms:
                    output = args.work/name/route/arm/'out'
                    executed = subprocess.run([str(output)], timeout=10)
                    if executed.returncode != (args.objects+1) % 256:
                        raise RuntimeError(f'bad native ELF chain exit {executed.returncode}')
            if name.endswith('wasm-objects'):
                for arm in arms:
                    checked(['node', '-e', 'const fs=require("fs");WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(({instance})=>{if(instance.exports.entry(1)!==Number(process.argv[2]))process.exit(1)}).catch(()=>process.exit(1));',
                             args.work/name/route/arm/'out', args.objects+1])
            medians = {arm: {'wall_ms': statistics.median(row['wall_ms'] for row in samples),
                            'instructions': statistics.median(row['instructions'] for row in samples) if use_perf else None}
                       for arm, samples in rows.items()}
            ratios = {key: medians['candidate'][key]/medians['baseline'][key]
                      for key in ['wall_ms', 'instructions'] if medians['baseline'][key] is not None}
            report['cells'].append({'case': name, 'route': route, 'commands': commands,
                                    'cache_env': {arm: envs[arm]['BALD_CACHE'] for arm in arms},
                                    'wall_commands': wall_commands, 'wall_cache_env': {arm: wall_envs[arm]['BALD_CACHE'] for arm in arms},
                                    'samples': rows, 'medians': medians, 'candidate_over_baseline': ratios,
                                    'comparison_sha256': next(iter(hashes)), 'wall_comparison_sha256': next(iter(wall_hashes)),
                                    'output_sha256': {arm: sorted({row['output_sha256'] for row in samples}) for arm, samples in rows.items()},
                                    'wall_output_sha256': {arm: sorted({row['wall_output_sha256'] for row in samples}) for arm, samples in rows.items()}})
            save()
            print(f'{name}/{route}: '+', '.join(f'{key} {value:.4f}x' for key, value in ratios.items()), flush=True)
    report['binary_sha256_after'] = {
        arm: {binary: digest(Path(info['path'])) for binary, info in binaries.items()}
        for arm, binaries in report['binaries'].items()
    }
    if any(report['binary_sha256_after'][arm][binary] != info['sha256']
           for arm, binaries in report['binaries'].items() for binary, info in binaries.items()):
        save()
        raise RuntimeError('a measured binary changed during the run')
    report['input_sha256_after'] = {name: digest(args.work/name) for name in report['input_sha256']}
    if report['input_sha256_after'] != report['input_sha256']:
        save()
        raise RuntimeError('the immutable corpus changed during the run')
    report['completed_utc'] = datetime.now(timezone.utc).isoformat()
    report['median_instruction_limit'] = 1.01 if use_perf else None
    report['failed_instruction_cells'] = [
        {'case': cell['case'], 'route': cell['route'],
         'ratio': cell['candidate_over_baseline']['instructions']}
        for cell in report['cells']
        if use_perf and cell['candidate_over_baseline']['instructions'] > 1.01
    ]
    report['all_instruction_cells_pass'] = not report['failed_instruction_cells'] if use_perf else None
    save()
    if report['failed_instruction_cells']:
        raise SystemExit('median instruction limit exceeded: '+str(report['failed_instruction_cells']))


if __name__ == '__main__':
    main()
