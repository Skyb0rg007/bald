#!/usr/bin/env python3
"""Affected PE controls: GNU GC/REL32, manifest dependencies, default null-link."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess

from bench_env import controlled_environment


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--cpu', type=int, default=31)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--case', action='append')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = controlled_environment()
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}

    def run(command, environment=env):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                                capture_output=True, timeout=90)
        assert result.returncode == 0, str(command) + '\n' + result.stderr.decode(errors='replace')
        return result

    drivers = {}
    aliases = {'baseline': 'base', 'candidate': 'cand'}
    for arm, binary in binaries.items():
        directory = root / aliases[arm]
        directory.mkdir(exist_ok=True)
        for mode in ['ld', 'lld-link']:
            driver = directory / mode
            driver.unlink(missing_ok=True)
            driver.symlink_to(binary)
            drivers[arm, mode] = driver

    def assemble(name, body):
        source = root / (name + '.s')
        source.write_text(body)
        obj = source.with_suffix('.obj')
        run(['llvm-mc', '-triple=x86_64-windows-msvc', '-filetype=obj', source, '-o', obj])
        return obj

    start = '.text\n.globl mainCRTStartup\nmainCRTStartup:mov $42,%eax\nret\n'
    plain = assemble('plain', start)
    body = start
    for index in range(512):
        body += f'call function{index}\n'
    for index in range(512):
        body += f'.section .text$f{index},"xr"\n.globl function{index}\nfunction{index}:ret\n'
    gc = assemble('all-reachable', body)
    relative = assemble('relative', start + '.rept 8192\ncall target\n.endr\n.section .text$target,"xr"\n.globl target\ntarget:ret\n')
    relative_bytes = relative.read_bytes()
    assert struct.unpack_from('<H', relative_bytes, 20 + 32)[0] == 8192
    assert struct.unpack_from('<H', gc.read_bytes(), 20 + 32)[0] == 512
    dependencies = ["/manifestdependency:type='win32' name='Fixture.Dependency" + str(index)
                    + "' version='6.0.0.0'" for index in range(64)]
    cases = {
        'gnu-all-reachable-gc': ('ld', gc, ['--gc-sections']),
        'gnu-dense-rel32': ('ld', relative, []),
        'manifest-dependencies': ('lld-link', plain, ['/manifest', *dependencies]),
        'default-null-no-dependencies': ('lld-link', plain, ['/incremental']),
    }

    def facts(path, case):
        data = path.read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        count = struct.unpack_from('<H', data, pe + 6)[0]
        entry = struct.unpack_from('<I', data, pe + 40)[0]
        table = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
        sections = []
        found = False
        call_fact = {}
        for index in range(count):
            offset = table + 40 * index
            name = data[offset:offset + 8].rstrip(b'\0').decode()
            size, rva, raw_size, raw = struct.unpack_from('<4I', data, offset + 8)
            sections.append((name, size))
            if rva <= entry < rva + min(size, raw_size):
                at = raw + entry - rva
                assert data[at:at + 6] == bytes.fromhex('b82a000000c3')
                found = True
                calls = 512 if case == 'gnu-all-reachable-gc' else 8192 if case == 'gnu-dense-rel32' else 0
                targets = []
                for call in range(calls):
                    offset = at + 6 + call * 5
                    assert data[offset] == 0xe8
                    target = offset + 5 + struct.unpack_from('<i', data, offset + 1)[0]
                    assert raw <= target < raw + raw_size and data[target] == 0xc3
                    targets.append(target - raw)
                if calls:
                    assert len(set(targets)) == (512 if case == 'gnu-all-reachable-gc' else 1)
                    call_fact = {'verified_calls': calls, 'distinct_targets': len(set(targets))}
        assert found
        return {'entry_returns': 42, 'sections': sections, **call_fact}

    report = {'counter': 'instructions:u', 'matched_pairs': args.samples, 'cpu': args.cpu,
              'harness_sha256': digest(Path(__file__)),
              'artifacts': {arm: {'path': str(binary), 'sha256': digest(binary)}
                            for arm, binary in binaries.items()},
              'inputs': {obj.name: digest(obj) for obj in [plain, gc, relative]}, 'rows': []}
    for case, (mode, obj, flags) in cases.items():
        if args.case and case not in args.case:
            continue
        row = {'case': case, 'personality': mode, 'samples': {arm: [] for arm in binaries},
               'facts': {}, 'commands': {}, 'routes': {}}
        for pair in range(args.samples):
            for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                output = root / (aliases[arm] + '-' + case + '.exe')
                options = (['-m', 'i386pep', '-e', 'mainCRTStartup', '--no-insert-timestamp', '-o', output]
                           if mode == 'ld' else ['/entry:mainCRTStartup', '/subsystem:console',
                                                '/nodefaultlib', '/timestamp:0', '/out:' + str(output)])
                command = [drivers[arm, mode], '--no-fork', '--threads=1', *options, *flags, obj]
                arm_env = dict(env, BALD_CACHE='off')
                null = case.startswith('default-null')
                if null:
                    arm_env.pop('BALD_CACHE', None)
                    command.insert(3, '--stats')
                    for cache in root.glob(output.name + '.bald-cache*'):
                        if cache.is_file() or cache.is_symlink():
                            cache.unlink()
                prefix = root / f'{case}-{pair}-{arm}'
                if null:
                    seeded = run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u',
                                  '-o', str(prefix) + '.seed.perf', '--', *command], arm_env)
                    Path(str(prefix) + '.seed.stderr').write_bytes(seeded.stderr)
                log = Path(str(prefix) + '.perf')
                result = run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u',
                              '-o', log, '--', *command], arm_env)
                Path(str(prefix) + '.stderr').write_bytes(result.stderr)
                if null:
                    assert b'null-link' in result.stderr, result.stderr
                    row['routes'][arm] = 'null-link'
                row['samples'][arm].append(int(re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)[1]))
                row['facts'][arm] = facts(output, case)
                row['commands'][arm] = list(map(str, command))
                if case == 'gnu-all-reachable-gc':
                    assert dict(row['facts'][arm]['sections'])['.text'] == 6 + 512 * 6
                if case == 'gnu-dense-rel32':
                    assert dict(row['facts'][arm]['sections'])['.text'] == 6 + 8192 * 5 + 1
                if case == 'manifest-dependencies':
                    manifest = Path(str(output) + '.manifest').read_bytes()
                    assert all(("Fixture.Dependency" + str(index) + "'").encode() in manifest for index in range(64))
                    row['facts'][arm]['manifest_sha256'] = hashlib.sha256(manifest).hexdigest()
                if null:
                    assert not Path(str(output) + '.manifest').exists()
        assert row['facts']['baseline'] == row['facts']['candidate']
        row['percent_change'] = (statistics.median(row['samples']['candidate']) /
                                 statistics.median(row['samples']['baseline']) - 1) * 100
        row['pass'] = row['percent_change'] < 1
        report['rows'].append(row)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(case, f'{row["percent_change"]:+.6f}%', flush=True)


if __name__ == '__main__':
    main()
