#!/usr/bin/env python3
"""F1279 PE i386 DW2: matched cold, null and retained-edit instruction controls."""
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


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--pairs', type=int, default=15)
    parser.add_argument('--oracle-only', '--semantic-only', dest='semantic_only', action='store_true')
    parser.add_argument('--cpu', type=int, default=31)
    args = parser.parse_args()
    assert args.semantic_only or args.pairs == 15, 'hardware qualification requires exactly 15 matched pairs'
    os.sched_setaffinity(0, {args.cpu})
    root = args.out.resolve(); root.mkdir(parents=True, exist_ok=True)
    assert not (root / 'report.json').exists(), 'preserve earlier measurements'
    fixture = Path(__file__).with_name('test-correctness-remaining41-pe-eh.py').resolve()
    original_argv = sys.argv
    sys.argv = [str(fixture), '--binaries', str(args.baseline.resolve().parent), '--frontend', args.frontend]
    try:
        namespace = runpy.run_path(str(fixture), run_name='bald_pe_eh_fixture')
    finally:
        sys.argv = original_argv
    helper = namespace['Unwind']('runTest'); helper.setUp()
    original_root = helper.root
    for path in original_root.iterdir():
        if path.suffix in ['.h', '.cc', '.o']:
            shutil.copy2(path, root / path.name)
    helper.root = root
    (root / 'ordinary.cc').write_text((root / 'b.cc').read_text() + '\nint use1(int x,int*c){return mid(x,c)*2;}\n')
    helper.compile('ordinary', ['-O2', '-fomit-frame-pointer'])
    shutil.copy2(root / 'a.o', root / 'a64.o')
    (root / 'h.h').write_text(helper.header.replace('b[64]', 'b[96]'))
    helper.compile('a', ['-O0'])
    shutil.copy2(root / 'a.o', root / 'a96.o')
    (root / 'h.h').write_text(helper.header)
    shutil.copy2(root / 'a64.o', root / 'a.o')
    (root / 'fixture.py').write_bytes(fixture.read_bytes())
    (root / 'benchmark.py').write_bytes(Path(__file__).read_bytes())
    arms = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'counter': None if args.semantic_only else 'instructions:u', 'cpu': args.cpu, 'pairs': 0 if args.semantic_only else args.pairs,
              'phase': 'semantic-smoke' if args.semantic_only else 'performance',
              'frontend': args.frontend, 'strict_limit_percent': 1, 'configuration': ['--no-insert-timestamp', '--build-id=none'],
              'harness_sha256': digest(__file__), 'fixture_sha256': digest(fixture),
              'artifacts': {name: {'path': str(path), 'sha256': digest(path)} for name, path in arms.items()},
              'inputs': {path.name: digest(path) for path in root.iterdir() if path.suffix in ['.h', '.cc', '.o', '.py']},
              'environment': {'BALD_CACHE': 'separate per arm for warm cases; off for cold', 'workers': 1, 'filesystem': 'warm', 'tools': {name: subprocess.run([name, '--version'], capture_output=True, text=True).stdout.splitlines()[0] for name in ['clang++', 'i686-w64-mingw32-g++', 'llvm-dwarfdump', 'wine']}}, 'rows': []}
    rng = random.Random(1279)
    raw_tool = helper.tool
    def eh_command(command):
        if '--no-insert-timestamp' in command and '--build-id=none' not in command:
            return [*command, '--build-id=none']
        return command
    def eh_tool(command, cache=False):
        return raw_tool(eh_command(command), cache)
    helper.tool = eh_tool

    def bind(arm_root, binary):
        helper.root = arm_root
        helper.binary = binary
        for alias in ['ld', 'ld.lld']:
            path = arm_root / alias
            path.unlink(missing_ok=True); path.symlink_to(binary)
        helper.objects = {name: root / (name + '.o') for name in ['a', 'b', 'ordinary']}

    def proof(image, kind, arm):
        symbols = helper.checked(['i686-w64-mingw32-nm', image]).decode()
        values = re.findall(r'^([0-9a-fA-F]+) [Tt] _+Z3midiPi$', symbols, re.M)
        assert len(values) == 1
        address = int(values[0], 16)
        frames = helper.checked(['llvm-dwarfdump', '--eh-frame', image]).decode()
        starts = [int(value, 16) for value in re.findall(r' FDE [^\n]*pc=([0-9a-fA-F]+)\.\.\.', frames)]
        expected = 1 if kind == 'ordinary' or arm == 'candidate' else 2
        assert starts.count(address) == expected, (kind, arm, starts.count(address))
        return {'winner_fdes': expected, 'sha256': digest(image)}

    def execute(image, logstem):
        environment = dict(os.environ, WINEDEBUG='-all', WINEPATH=helper.dll_path, WINEDLLOVERRIDES='winedbg.exe=d')
        result = subprocess.run(['wine', image], cwd=helper.root, env=environment, capture_output=True, timeout=90)
        logstem.with_suffix('.stdout').write_bytes(result.stdout)
        logstem.with_suffix('.stderr').write_bytes(result.stderr)
        assert result.returncode == 0, (result.stdout + result.stderr)[-4000:]
        assert result.stdout.decode().replace('\r', '') == ('caught2 2\ncaught1 3\n' * 3) + 'dtors 6\n'

    try:
        for kind in ['ordinary', 'discarded-comdat', 'null-link', 'retained-loser-edit']:
            for flavor in ['ld', 'ld.lld']:
                cell = root / (kind + '-' + flavor); cell.mkdir()
                counts = {name: [] for name in arms}; commands = {}; facts = {}
                order = ('ordinary',) if kind == 'ordinary' else ('b', 'a')
                warm = kind in ['null-link', 'retained-loser-edit']
                for arm, binary in arms.items():
                    arm_root = cell / arm; arm_root.mkdir()
                    bind(arm_root, binary)
                    shutil.copy2(root / ('a96.o' if kind == 'retained-loser-edit' else 'a64.o'), root / 'a.o')
                    captured = []
                    original_tool = helper.tool
                    def capture(command, cache=False):
                        captured.append(list(map(str, eh_command(command))))
                        return original_tool(command, cache)
                    helper.tool = capture
                    try:
                        image, _ = helper.image(flavor, order, warm=warm)
                    finally:
                        helper.tool = original_tool
                    commands[arm] = captured[-1]
                    if warm:
                        # perf changes PATH; PE includes PATH in its argument identity.
                        # Seed through the same launcher before timing null/edit routes.
                        seed_env = dict(os.environ, BALD_CACHE=str(arm_root / 'cache'), DEBUGINFOD_URLS='')
                        seed_command = commands[arm] if args.semantic_only else ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(cell / (arm + '-seed.perf')), '--', *commands[arm]]
                        seed = subprocess.run(seed_command,
                                              cwd=arm_root, env=seed_env, capture_output=True, timeout=120)
                        (cell / (arm + '-seed.stderr')).write_bytes(seed.stderr)
                        assert seed.returncode == 0, seed.stderr.decode(errors='replace')
                    proof(image, kind, arm)
                routes = {name: [] for name in arms}
                iterations = (2 if kind == 'retained-loser-edit' else 1) if args.semantic_only else args.pairs
                for pair in range(iterations):
                    shuffled = list(arms); rng.shuffle(shuffled)
                    if kind == 'retained-loser-edit':
                        shutil.copy2(root / ('a64.o' if pair % 2 == 0 else 'a96.o'), root / 'a.o')
                    for arm in shuffled:
                        binary = arms[arm]; arm_root = cell / arm; bind(arm_root, binary)
                        environment = dict(os.environ, BALD_CACHE=str(arm_root / 'cache') if warm else 'off', DEBUGINFOD_URLS='')
                        stem = f'{pair}-{arm}'
                        perf = cell / (stem + '.perf')
                        command = commands[arm] if args.semantic_only else ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(perf), '--', *commands[arm]]
                        result = subprocess.run(command,
                                                cwd=arm_root, env=environment, capture_output=True, timeout=120)
                        (cell / (stem + '.stderr')).write_bytes(result.stderr)
                        assert result.returncode == 0, result.stderr.decode(errors='replace')
                        if not args.semantic_only:
                            count = int(re.search(r'^(\d+),[^\n]*instructions:u', perf.read_text(), re.M)[1])
                            counts[arm].append(count)
                        is_null = b'bald: null-link:' in result.stderr
                        if warm:
                            assert is_null == (kind == 'null-link'), (kind, arm, result.stderr)
                        image = arm_root / 'out.exe'; facts.setdefault(arm, {}).update(proof(image, kind, arm))
                        if kind == 'retained-loser-edit':
                            fresh, _ = helper.image(flavor, order, output='fresh/out.exe', incremental=True)
                            assert image.read_bytes() == fresh.read_bytes(), (kind, arm, pair)
                            facts[arm]['retained_equals_fresh'] = True
                        routes[arm].append({'pair': pair, 'null': is_null, 'status': result.returncode, 'output_sha256': digest(image), 'retained_equals_fresh': kind == 'retained-loser-edit'})
                        if pair == 0 or kind == 'retained-loser-edit' and pair == 1:
                            if arm == 'candidate' or kind == 'ordinary':
                                execute(image, cell / f'{pair}-{arm}-wine')
                                facts[arm]['wine_catches'] = 6; facts[arm]['wine_dtors'] = 6
                baseline, candidate = (statistics.median(counts[name]) for name in arms) if not args.semantic_only else (None, None)
                change = (candidate / baseline - 1) * 100 if not args.semantic_only else None
                report['rows'].append({'case': kind, 'flavor': flavor, 'samples': counts, 'commands': commands,
                                       'facts': facts, 'routes': routes, 'percent_change': change, 'pass': change < 1 if not args.semantic_only else None, 'semantic_pass': True})
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                print(args.frontend, kind, flavor, change, flush=True)
        report['cells'] = len(report['rows']); report['all_pass'] = all(row['semantic_pass'] if args.semantic_only else row['pass'] for row in report['rows'])
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    finally:
        helper.doCleanups()


if __name__ == '__main__':
    main()
