#!/usr/bin/env python3
"""Shipping-binary F398–417 performance guard, with verified cold/null routes.

4096 simple Itanium symbols exercise GNU/LLVM extern-C++ matching and PE
/lldmap demangling. Each cell alternates baseline/candidate order, validates
output bytes and symbol identities, and gates median instructions:u at 1.01.
Cold disables Bald reuse; filesystem pages are warmed. Binaries are copied
before measurement so snapshots cannot alter source executable ctime or be
silently replaced by later builds.
"""
import argparse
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
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def checked(command, **kwargs):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=120, **kwargs)
    if result.returncode:
        raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
    return result


def corpus(directory, count):
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / 'symbols.s'
    source.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n' + ''.join(
        f'.globl _ZN5bench8func{i:04}Ev\n_ZN5bench8func{i:04}Ev: ret\n' for i in range(count)))
    objects = {}
    for name, target in [('elf', 'x86_64-linux-gnu'), ('pe', 'x86_64-windows-gnu')]:
        objects[name] = directory / f'{name}.o'
        checked(['clang', f'--target={target}', '-c', source, '-o', objects[name]])
    script = directory / 'matching.map'
    script.write_text('V { global: extern "C++" { bench::func*; }; local: *; };')
    return objects, script


def elf_output(path, count):
    data = bytearray(path.read_bytes())
    table = struct.unpack_from('<Q', data, 40)[0]
    stride, size = struct.unpack_from('<HH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, table + stride * i) for i in range(size)]
    symbols = next(h for h in sections if h[1] == 11)
    versions = next(h for h in sections if h[1] == 0x6fffffff)
    strings = sections[symbols[6]]
    strings = data[strings[4]:strings[4] + strings[5]]
    names = []
    definitions = []
    for at in range(symbols[4], symbols[4] + symbols[5], symbols[9]):
        name, info, visibility, section, value, symbol_size = struct.unpack_from('<IBBHQQ', data, at)
        name = bytes(strings[name:]).split(b'\0', 1)[0]
        if section and name.startswith(b'_ZN5bench8func'):
            names.append(name.decode())
            version = struct.unpack_from('<H', data, versions[4] + 2 * ((at - symbols[4]) // symbols[9]))[0]
            assert version == 2, (name, version)
            definitions.append((name.decode(), info, visibility, value, symbol_size, version))
    assert sorted(names) == [f'_ZN5bench8func{i:04}Ev' for i in range(count)], len(names)
    # F359 intentionally changes GNU_STACK p_align from 0 to 16. Preserve raw
    # hashes, and normalize this one independently documented baseline delta.
    phoff = struct.unpack_from('<Q', data, 32)[0]
    phsize, phcount = struct.unpack_from('<HH', data, 54)
    for i in range(phcount):
        at = phoff + i * phsize
        if struct.unpack_from('<I', data, at)[0] == 0x6474e551:
            alignment = struct.unpack_from('<Q', data, at + 48)[0]
            assert alignment in (0, 16), alignment
            struct.pack_into('<Q', data, at + 48, 0)
    name_table = sections[struct.unpack_from('<H', data, 62)[0]]
    labels = data[name_table[4]:name_table[4] + name_table[5]]
    section_hashes = {bytes(labels[h[0]:]).split(b'\0', 1)[0].decode(): hashlib.sha256(data[h[4]:h[4] + h[5]]).hexdigest() for h in sections if h[1] != 8}
    return {'export_count': len(names), 'export_version_indices': [2], 'semantic_sha256': hashlib.sha256(json.dumps(sorted(definitions)).encode()).hexdigest(),
            'comparison_sha256': hashlib.sha256(data).hexdigest(), 'text_sha256': section_hashes['.text'],
            'section_sha256': section_hashes, 'program_header_types': [struct.unpack_from('<I', data, phoff + i * phsize)[0] for i in range(phcount)]}


def pe_output(path, report, count):
    text = report.read_text()
    names = sorted(re.findall(r'bench::func[0-9]{4}\(\)', text))
    assert names == [f'bench::func{i:04}()' for i in range(count)], len(names)
    return {'map_symbol_count': len(names), 'semantic_sha256': hashlib.sha256('\n'.join(names).encode()).hexdigest(),
            'comparison_sha256': digest(path), 'map_sha256': digest(report)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-dir', type=Path, required=True)
    parser.add_argument('--candidate-dir', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--baseline-source', default='unspecified')
    parser.add_argument('--candidate-source', default='unspecified')
    parser.add_argument('--cpu', type=int, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--warmups', type=int, default=3)
    parser.add_argument('--symbols', type=int, default=4096)
    parser.add_argument('--gate', type=float, default=1.01)
    parser.add_argument('--only', help='restrict by case-name substring')
    args = parser.parse_args()
    assert 0 < args.symbols <= 10000
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    args.report = args.report.resolve()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    os.sched_setaffinity(0, {args.cpu})
    environment = controlled_environment()
    environment['DEBUGINFOD_URLS'] = ''
    checked(['perf', 'stat', '-x,', '-e', 'instructions:u', '--', 'true'], env=environment)
    objects, script = corpus(args.work / 'corpus', args.symbols)
    arms = {'baseline': args.baseline_dir.resolve(), 'candidate': args.candidate_dir.resolve()}
    cases = [(f'{kind}-{mode}', binary, mode, 'elf') for kind, binary in [('standalone', 'bald-elf'), ('dispatcher', 'bald')]
             for mode in ['ld', 'ld.lld']]
    cases += [(f'{kind}-lldmap', binary, 'lld-link', 'pe') for kind, binary in [('standalone', 'bald-pe'), ('dispatcher', 'bald')]]
    cases = [case for case in cases if not args.only or args.only in case[0]]
    if not cases:
        parser.error('--only did not select a benchmark case')
    required = sorted({binary for _, binary, _, _ in cases})
    report = {'created_utc': datetime.now(timezone.utc).isoformat(), 'host': platform.platform(),
              'source': {'baseline': args.baseline_source, 'candidate': args.candidate_source},
              'harness_sha256': digest(Path(__file__)), 'cpu': args.cpu, 'symbols': args.symbols,
              'samples': args.samples, 'warmups': args.warmups, 'gate': args.gate,
              'environment': {k: environment.get(k) for k in ['LANG', 'LC_ALL', 'TZ', 'LD_PRELOAD', 'MALLOC_CONF']},
              'tools': {tool: checked([tool, '--version']).stdout.decode().splitlines()[0] for tool in ['clang', 'perf']},
              'binaries': {}, 'inputs': {str(p): digest(p) for p in (args.work / 'corpus').iterdir()},
              'cells': [], 'schedule': [], 'limits': ['Single-thread synthetic corpus; filesystem pages warm.',
              'PE /lldmap explicitly disables the null route on the baseline; PE map cells measure cold only.',
              'instructions:u is gated; perf-launcher wall time is recorded but is not a time benchmark.',
              'ELF null arms explicitly reserve 4 program headers, matching incremental policy across revisions.',
              'ELF byte comparison normalizes only F359 GNU_STACK p_align=0/16; intentional PHDR and F376 ABS version-name changes may differ. Raw hashes, all section hashes and header types retained; exported definitions and text bytes must agree.']}

    def save():
        args.report.write_text(json.dumps(report, indent=2) + '\n')

    for arm, directory in arms.items():
        report['binaries'][arm] = {}
        for binary in required:
            source = directory / binary
            snapshot = args.work / 'binaries' / arm / binary
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            if snapshot.exists():
                snapshot.unlink()
            # Creating a hard link changes the source inode ctime, which
            # correctly invalidates caches in concurrent shipping replays.
            shutil.copy2(source, snapshot)
            report['binaries'][arm][binary] = {'source': str(source), 'path': str(snapshot),
                                             'sha256': digest(snapshot), 'size': snapshot.stat().st_size}
    save()
    failed = []
    for name, binary, mode, output_kind in cases:
        for route in (['cold', 'null'] if output_kind == 'elf' else ['cold']):
            commands, envs, rows = {}, {}, {arm: [] for arm in arms}
            for arm in arms:
                folder = args.work / name / route / arm
                folder.mkdir(parents=True, exist_ok=True)
                tool = folder / mode
                if not tool.exists():
                    tool.symlink_to(report['binaries'][arm][binary]['path'])
                flags = ['--no-fork', '--threads=1', '--stats']
                if route == 'null':
                    flags.append('--incremental')
                if output_kind == 'elf':
                    if route == 'null':
                        flags.append('--spare-program-headers=4')
                    flags += ['-shared', '--build-id=none', '--version-script', str(script), str(objects['elf']), '-o', str(folder / 'out')]
                else:
                    flags += ['/entry:mainCRTStartup', '/subsystem:console', '/opt:noref', '/timestamp:0',
                              f'/lldmap:{folder / "out.map"}', f'/out:{folder / "out"}', str(objects['pe'])]
                commands[arm] = [str(tool), *flags]
                envs[arm] = dict(environment, BALD_CACHE=str(folder / 'cache') if route == 'null' else 'off')
                for _ in range(args.warmups + 1):
                    checked(commands[arm], env=envs[arm])
            for sample in range(args.samples):
                order = ['baseline', 'candidate'] if sample % 2 == 0 else ['candidate', 'baseline']
                report['schedule'].append({'case': name, 'route': route, 'sample': sample, 'order': order})
                for arm in order:
                    folder = args.work / name / route / arm
                    counter = folder / 'perf.csv'
                    perf_command = ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(counter), '--', *commands[arm]]
                    start = time.perf_counter_ns()
                    result = checked(perf_command, env=envs[arm])
                    elapsed = (time.perf_counter_ns() - start) / 1_000_000
                    stderr = result.stderr.decode(errors='replace')
                    actual_null = bool(re.search(r'(^|\n)bald:\s+null[- ]link:\s+', stderr))
                    if (route == 'null') != actual_null:
                        raise RuntimeError((name, route, arm, 'unexpected actual route', stderr))
                    perf = counter.read_text()
                    values = [line.split(',')[0] for line in perf.splitlines() if ',instructions:u,' in line]
                    assert len(values) == 1 and values[0].isdigit(), perf
                    output = folder / 'out'
                    semantic = elf_output(output, args.symbols) if output_kind == 'elf' else pe_output(output, folder / 'out.map', args.symbols)
                    rows[arm].append({'sample': sample, 'instructions': int(values[0]), 'perf_launcher_wall_ms': elapsed,
                                      'output_sha256': digest(output), 'actual_null': actual_null,
                                      'stderr': stderr, 'perf_stat': perf, **semantic})
            keys = ['output_sha256', 'comparison_sha256', 'semantic_sha256'] + (['map_sha256'] if output_kind == 'pe' else [])
            for arm, samples in rows.items():
                for key in keys:
                    assert len({sample[key] for sample in samples}) == 1, (name, route, arm, key)
            cross_keys = ['semantic_sha256', 'text_sha256'] if output_kind == 'elf' else keys[1:]
            for key in cross_keys:
                assert rows['baseline'][0][key] == rows['candidate'][0][key], (name, route, key, rows['baseline'][0], rows['candidate'][0])
            medians = {arm: statistics.median(row['instructions'] for row in samples) for arm, samples in rows.items()}
            ratio = medians['candidate'] / medians['baseline']
            passed = ratio <= args.gate
            cell = {'case': name, 'binary': binary, 'mode': mode, 'route': route, 'commands': commands,
                    'cache_env': {arm: envs[arm]['BALD_CACHE'] for arm in arms}, 'rows': rows,
                    'output_bytes_equal': rows['baseline'][0]['output_sha256'] == rows['candidate'][0]['output_sha256'],
                    'comparison_bytes_equal': rows['baseline'][0]['comparison_sha256'] == rows['candidate'][0]['comparison_sha256'],
                    'median_instructions': medians, 'candidate_over_baseline': ratio, 'pass': passed}
            report['cells'].append(cell)
            if not passed:
                failed.append(f'{name}/{route}')
            save()
            print(f'{name}/{route}: {ratio:.6f}x ({medians["baseline"]:,} -> {medians["candidate"]:,}) {"PASS" if passed else "FAIL"}', flush=True)
    for arm, binaries in report['binaries'].items():
        for binary, info in binaries.items():
            assert digest(Path(info['path'])) == info['sha256'], (arm, binary, 'snapshot changed')
    report['inputs_after'] = {str(Path(p)): digest(Path(p)) for p in report['inputs']}
    assert report['inputs_after'] == report['inputs']
    report['failed_cells'] = failed
    report['completed_utc'] = datetime.now(timezone.utc).isoformat()
    save()
    if failed:
        raise SystemExit('instruction gate failed: ' + ', '.join(failed))


if __name__ == '__main__':
    main()
