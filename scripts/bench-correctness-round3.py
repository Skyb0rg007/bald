#!/usr/bin/env python3
"""Matched release instruction/latency controls for F1038–F1041."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import struct
import subprocess
import time

from bench_env import cold_link_environment
from correctness_pe_image import Pe


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=24)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = cold_link_environment()
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'counter': 'instructions:u', 'cpu': args.cpu, 'samples': args.samples,
              'environment': {k: env.get(k) for k in
                              ('BALD_CACHE', 'LD_PRELOAD', 'MALLOC_CONF', 'LANG', 'LC_ALL', 'TZ')},
              'artifacts': {arm: {'path': str(path), 'sha256': digest(path)}
                            for arm, path in binaries.items()},
              'harness_sha256': digest(Path(__file__)), 'inputs': {}, 'rows': [],
              'limits': ['Warm filesystem, cold Bald cache, pinned CPU, one thread, default allocator.',
                         'Synthetic PE controls; output entry code and backed data are decoded.',
                         'Latency is a separate direct-process run; concurrent host work can affect it.',
                         'Default MinGW debug bytes intentionally change; exact image equality is not required.',
                         'Renamed resource-object/archives use identical bytes under the baseline-compatible suffix.']}

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
        return result

    drivers = {}
    for arm, binary in binaries.items():
        folder = root / arm
        folder.mkdir(exist_ok=True)
        drivers[arm] = {}
        for name in ('ld.lld', 'lld-link', 'ld'):
            path = folder / name
            path.unlink(missing_ok=True)
            path.symlink_to(binary)
            drivers[arm][name] = path

    for arch, triple, emulation, prefix in (
            ('x64', 'x86_64-windows-gnu', 'i386pep', ''),
            ('x86', 'i686-windows-gnu', 'i386pe', '_')):
        folder = root / arch
        folder.mkdir(exist_ok=True)
        objects = {}
        for size, symbols, padding in [('small', 0, 0), ('large', 4096, 2 * 1024 * 1024)]:
            source = folder / (size + '.s')
            source.write_text('.text\n.globl ' + prefix + 'entry\n' + prefix +
                              'entry: movl $42,%eax\nret\n' +
                              ''.join(f'.globl {prefix}f{i}\n{prefix}f{i}: ret\n'
                                      for i in range(symbols)) +
                              f'.data\n.fill {padding},1,7\n')
            obj = source.with_suffix('.obj')
            run(['llvm-mc', '-triple=' + triple, '-filetype=obj', source, '-o', obj])
            objects[size] = obj
        rc = folder / 'payload.rc'
        rc.write_text('1 RCDATA { "round3-resource-payload\\0" }\n')
        resource = folder / 'payload.obj'
        run([('x86_64' if arch == 'x64' else 'i686') + '-w64-mingw32-windres',
             '-O', 'coff', rc, resource])
        renamed = resource.with_suffix('.res')
        renamed.write_bytes(resource.read_bytes())
        archive = folder / 'members.a'
        run(['llvm-ar', 'rcs', archive, objects['large']])
        renamed_archive = archive.with_suffix('.res')
        renamed_archive.write_bytes(archive.read_bytes())
        cases = [
            ('mingw-small', 'ld.lld', 'small', [], None),
            ('mingw-large', 'ld.lld', 'large', [], None),
            ('mingw-build-id', 'ld.lld', 'large', ['--build-id'], None),
            ('mingw-no-build-id', 'ld.lld', 'large', ['--build-id=none'], None),
            ('mingw-stripped', 'ld.lld', 'large', ['-s'], None),
            ('mingw-pdb', 'ld.lld', 'large', ['--pdb=out.pdb'], None),
            ('mingw-pdb-strip-debug', 'ld.lld', 'large', ['--pdb=out.pdb', '-S'], None),
            ('coff-large', 'lld-link', 'large', [], None),
            ('coff-build-id', 'lld-link', 'large', ['/build-id'], None),
            ('resource-object', 'ld.lld', 'small', [], resource),
            ('renamed-resource-object', 'ld.lld', 'small', [], renamed),
            ('renamed-archive', 'ld.lld', None, [], renamed_archive),
        ]
        for name, mode, size, extra, additional in cases:
            commands, outputs = {}, {}
            for arm in binaries:
                output = root / arm / 'out.exe'
                outputs[arm] = output
                flags = ['--no-fork', '--threads=1']
                if mode == 'lld-link':
                    flags += ['/entry:entry', '/subsystem:console', '/safeseh:no', '/out:' + str(output)]
                else:
                    flags += ['-m', emulation, '-e', prefix + 'entry', '-o', output]
                inputs = [objects[size]] if size else []
                if additional:
                    # Baseline rejects COFF/archive .res filenames: compare the exact same bytes.
                    selected = additional
                    if arm == 'baseline' and name == 'renamed-resource-object':
                        selected = resource
                    elif arm == 'baseline' and name == 'renamed-archive':
                        selected = archive
                    inputs += [selected]
                commands[arm] = [drivers[arm][mode], *flags, *extra, *inputs]

            def facts(path):
                image = Pe(path)
                entry = struct.unpack_from('<I', image.data, image.nt + 40)[0]
                assert image.data[image.offset(entry, 6):image.offset(entry, 6) + 6] == bytes.fromhex('b82a000000c3')
                if additional == resource or additional == renamed:
                    assert b'round3-resource-payload\0' in image.data
                    assert image.directory(2)[0] != 0
                section_bytes = {}
                for label in (b'.text', b'.data', b'.rsrc'):
                    if label in image.sections:
                        _, _, length, offset = image.sections[label]
                        section_bytes[label.decode()] = hashlib.sha256(image.data[offset:offset + length]).hexdigest()
                count = struct.unpack_from('<I', image.data, image.nt + 16)[0]
                return {'entry': 42, 'sections': section_bytes, 'coff_symbol_count': count,
                        'image_size': len(image.data), 'sha256': digest(path)}

            row = {'arch': arch, 'case': name, 'commands': {arm: list(map(str, command))
                                                          for arm, command in commands.items()},
                   'facts': {}, 'samples': {arm: [] for arm in binaries}}
            for arm, command in commands.items():
                run(command)
                row['facts'][arm] = facts(outputs[arm])
            assert row['facts']['baseline']['sections'] == row['facts']['candidate']['sections']
            orders = [['baseline', 'candidate'], ['candidate', 'baseline']] * ((args.samples + 1) // 2)
            random.Random('round3:' + arch + ':' + name).shuffle(orders)
            for order in orders[:args.samples]:
                for arm in order:
                    log = root / 'counter.csv'
                    run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u',
                         '-o', log, '--', *commands[arm]])
                    match = re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)
                    assert match, log.read_text()
                    start = time.perf_counter_ns()
                    run(commands[arm])
                    elapsed = time.perf_counter_ns() - start
                    row['samples'][arm].append({'instructions': int(match[1]), 'direct_ns': elapsed})
            for arm in binaries:
                assert facts(outputs[arm]) == row['facts'][arm]
            medians = {arm: statistics.median(sample['instructions'] for sample in samples)
                       for arm, samples in row['samples'].items()}
            row['median_instructions'] = medians
            row['candidate_over_baseline'] = medians['candidate'] / medians['baseline']
            row['median_direct_ns'] = {arm: statistics.median(sample['direct_ns'] for sample in samples)
                                       for arm, samples in row['samples'].items()}
            report['rows'].append(row)
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(arch, name, f'{100 * (row["candidate_over_baseline"] - 1):+.4f}%', flush=True)
    for path in root.glob('*/*'):
        if path.suffix in ('.obj', '.res', '.a', '.rc', '.s'):
            report['inputs'][str(path.relative_to(root))] = digest(path)
    assert all(digest(path) == report['artifacts'][arm]['sha256'] for arm, path in binaries.items())
    report['median_instruction_limit'] = 1.01
    report['all_pass'] = all(row['candidate_over_baseline'] <= 1.01 for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(not report['all_pass'])


if __name__ == '__main__':
    main()
