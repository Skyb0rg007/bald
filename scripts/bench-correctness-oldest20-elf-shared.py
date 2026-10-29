#!/usr/bin/env python3
"""Dense shared-output/DSO matched controls for incoming F1349 composition."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
import sys
from bench_env import controlled_environment
from correctness_elf_support import Elf
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=29)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    assert not root.exists(), 'retain previous measurements'
    root.mkdir(parents=True)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=120)
        assert result.returncode == 0, (list(map(str, command)), result.stderr.decode(errors='replace'))
        return result

    count = 512
    expected = sum(i % 7 + 1 for i in range(count))
    provider = root / 'provider.s'
    provider.write_text('.data\n' + ''.join(
        f'.globl v{i}\n.type v{i},@object\nv{i}:.long {i % 7 + 1}\n.size v{i},4\n'
        for i in range(count)) + '.section .note.GNU-stack,"",@progbits\n')
    consumer = root / 'consumer.s'
    consumer.write_text('.text\n.globl read_exports\n.type read_exports,@function\nread_exports:\nxor %eax,%eax\n'
                        + ''.join(f'mov v{i}@GOTPCREL(%rip),%rcx\nadd (%rcx),%eax\n' for i in range(count))
                        + 'ret\n.size read_exports,.-read_exports\n.section .note.GNU-stack,"",@progbits\n')
    for source in [provider, consumer]:
        run(['clang', '-c', source, '-o', source.with_suffix('.o')])
    library = root / 'libprovider.so'
    run(['/usr/bin/ld', '-shared', '-soname', library.name, provider.with_suffix('.o'), '-o', library])
    objects = [consumer.with_suffix('.o'), library]
    flags = ['-shared', '--no-as-needed', '-rpath', root]
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'counter': 'instructions:u', 'cpu': args.cpu, 'pairs': args.samples,
              'harness_sha256': digest(Path(__file__)),
              'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'rows': []}

    def facts(path):
        image = Elf(path)
        symbols = image.symbols(dynamic=True)
        imported = [name for name, value in symbols.items() if name.startswith('v') and name[1:].isdigit() and value[4] == 0]
        relas = run(['readelf', '-rW', path]).stdout
        probe = ('import ctypes;lib=ctypes.CDLL(' + repr(str(path)) + ');'
                 'print(lib.read_exports())')
        value = int(run([sys.executable, '-c', probe]).stdout)
        assert value == expected
        return {'imported_variables': len(imported),
                'got_relocations': relas.count(b'R_X86_64_GLOB_DAT'),
                'exported_reader': symbols['read_exports'][4] != 0,
                'runtime_value': value}

    rng = random.Random(1349)
    for flavor in ['ld', 'ld.lld']:
        reference = '/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')
        oracle = root / ('oracle-' + flavor + '.so')
        run([reference, *flags, *objects, '-o', oracle])
        oracle_facts = facts(oracle)
        assert oracle_facts == {'imported_variables': count, 'got_relocations': count,
                                'exported_reader': True, 'runtime_value': expected}
        samples = {arm: [] for arm in binaries}
        observed = {}
        commands = {}
        for pair in range(args.samples):
            order = list(binaries)
            rng.shuffle(order)
            for arm in order:
                alias = root / flavor
                alias.unlink(missing_ok=True)
                alias.symlink_to(binaries[arm])
                output = root / (arm + '-' + flavor + '.so')
                command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', output]
                commands[arm] = list(map(str, command))
                if pair == 0:
                    run(command)
                log = root / f'{flavor}-{pair}-{arm}.perf'
                run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                instructions = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                assert instructions > 0
                samples[arm].append(instructions)
                observed[arm] = facts(output)
                assert observed[arm] == oracle_facts
        baseline = statistics.median(samples['baseline'])
        candidate = statistics.median(samples['candidate'])
        change = (candidate / baseline - 1) * 100
        row = {'case': 'dense-shared-dso-512', 'flavor': flavor, 'samples': samples,
               'percent_change': change, 'pass': candidate * 100 < baseline * 101,
               'reference_facts': oracle_facts, 'arm_facts': observed,
               'baseline_matches_oracle': observed['baseline'] == oracle_facts, 'commands': commands}
        report['rows'].append(row)
        print(flavor, change, 'PASS' if row['pass'] else 'FAIL', flush=True)
    for arm, path in binaries.items():
        assert digest(path) == report['artifacts'][arm]['sha256']
    report['status'] = 'passed' if all(row['pass'] for row in report['rows']) else 'failed'
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
