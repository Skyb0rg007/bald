#!/usr/bin/env python3
"""Matched shipping PE/PDB cold, null and edit instruction controls for F645."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import time
import uuid
from bench_env import controlled_environment


def checked(command, **kwargs):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=120, **kwargs)
    if result.returncode:
        raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
    return result


def perf_command(command, counters):
    # The distribution perf launcher can change PATH/PWD and other hashed
    # environment values. Warm and measured links must use the same launcher.
    return ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counters, '--', *command]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity(image, pdb):
    data = image.read_bytes()
    start = data.index(b'RSDS')
    guid = str(uuid.UUID(bytes_le=data[start+4:start+20])).upper()
    summary = checked(['llvm-pdbutil', 'dump', '-summary', pdb]).stdout.decode().upper()
    assert guid in summary, (guid, summary)
    pe = struct.unpack_from('<I', data, 60)[0]
    size = struct.unpack_from('<H', data, pe+20)[0]
    count = struct.unpack_from('<H', data, pe+6)[0]
    text = next((raw, at) for name, virtual, rva, raw, at in
                (struct.unpack_from('<8sIIII', data, pe+24+size+40*i) for i in range(count))
                if name.rstrip(b'\0') == b'.text')
    raw, at = text
    return {'guid': guid, 'text_sha256': hashlib.sha256(data[at:at+raw]).hexdigest(),
            'image_size': len(data), 'pdb_size': pdb.stat().st_size,
            'image_sha256': digest(image), 'pdb_sha256': digest(pdb)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline-dir', 'candidate-dir', 'work', 'report']:
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--baseline-source', required=True)
    parser.add_argument('--candidate-source', required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=95)
    args = parser.parse_args()
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    os.sched_setaffinity(0, {args.cpu})
    corpus = args.work/'corpus'
    corpus.mkdir(exist_ok=True)
    objects = []
    for i in range(32):
        source = corpus/f'unit{i}.c'
        source.write_text(''.join(f'__declspec(noinline) int f{i}_{j}(int x){{return x+{i+j};}}\n' for j in range(32)))
        obj = source.with_suffix('.obj')
        checked(['clang', '--target=x86_64-windows-msvc', '-g', '-gcodeview', '-O1', '-c', source, '-o', obj])
        objects.append(obj)
    hot = corpus/'hot.c'
    versions = []
    for value in [7, 8]:
        hot.write_text(f'__declspec(noinline) int changed(void){{return {value};}}')
        obj = corpus/f'hot{value}.obj'
        checked(['clang', '--target=x86_64-windows-msvc', '-g', '-gcodeview', '-O1', '-c', hot, '-o', obj])
        versions.append(obj)
    report = {'created_utc': datetime.now(timezone.utc).isoformat(), 'source': {'baseline': args.baseline_source, 'candidate': args.candidate_source},
              'cpu': args.cpu, 'samples': args.samples, 'harness_sha256': digest(Path(__file__)),
              'limits': ['Synthetic 32-unit CodeView corpus; native Windows execution unavailable.',
                         'Warmups and measured links use the same perf launcher environment.',
                         'Identity intentionally changes under F645; compare text and matched PDB/image GUIDs.',
                         'Edit controls record the actual route, including baseline proof declines.'],
              'binaries': {}, 'inputs': {str(p): digest(p) for p in [*objects, *versions]}, 'cells': []}
    environment = controlled_environment()
    report['tools'] = {tool: checked([tool, '--version']).stdout.decode(errors='replace').splitlines()[0]
                       for tool in ['clang', 'llvm-pdbutil', 'perf']}
    report['environment'] = {key: environment.get(key) for key in ['LD_PRELOAD', 'MALLOC_CONF', 'LANG', 'LC_ALL', 'TZ']}
    for route in ['cold', 'null', 'edit']:
        commands, envs, folders, previous = {}, {}, {}, {}
        rows = {'baseline': [], 'candidate': []}
        for arm in rows:
            binary = getattr(args, arm+'_dir').resolve()/'bald-pe'
            report['binaries'][arm] = {'path': str(binary), 'sha256': digest(binary)}
            folder = args.work/route/arm
            folder.mkdir(parents=True, exist_ok=True)
            folders[arm] = folder
            driver = folder/'lld-link'
            if not driver.exists():
                driver.symlink_to(binary)
            shutil.copyfile(versions[0], folder/'hot.obj')
            flags = ['--no-fork', '--threads=1', '--stats', '/dll', '/noentry', '/nodefaultlib',
                     '/debug', '/Brepro', f'/pdb:{folder}/out.pdb', '/pdbaltpath:out.pdb', f'/out:{folder}/out.dll']
            commands[arm] = [driver, *flags, *(['/incremental'] if route != 'cold' else []), *objects, folder/'hot.obj']
            envs[arm] = dict(environment, BALD_CACHE=str(folder/'cache') if route != 'cold' else 'off')
            for _ in range(4):
                warmed = checked(perf_command(commands[arm], folder/'warm-perf.csv'), cwd=folder, env=envs[arm])
            if route != 'cold':
                assert re.search(rb'(?m)^bald: null-link:', warmed.stderr), warmed.stderr.decode(errors='replace')
            previous[arm] = identity(folder/'out.dll', folder/'out.pdb')
        for sample in range(args.samples):
            for arm in (['baseline', 'candidate'] if sample % 2 == 0 else ['candidate', 'baseline']):
                folder = folders[arm]
                if route == 'edit':
                    shutil.copyfile(versions[(sample+1) % 2], folder/'hot.obj')
                perf = folder/'perf.csv'
                start = time.perf_counter_ns()
                result = checked(perf_command(commands[arm], perf), cwd=folder, env=envs[arm])
                elapsed = (time.perf_counter_ns()-start)/1e6
                counters = [line.split(',')[0] for line in perf.read_text().splitlines() if ',instructions:u,' in line]
                assert len(counters) == 1 and counters[0].isdigit(), perf.read_text()
                stderr = result.stderr.decode(errors='replace')
                if route == 'null':
                    assert re.search(r'(?m)^bald: null-link:', stderr), stderr
                elif route == 'edit':
                    assert not re.search(r'(?m)^bald: null-link:', stderr), stderr
                output = identity(folder/'out.dll', folder/'out.pdb')
                if route == 'edit':
                    assert output['text_sha256'] != previous[arm]['text_sha256'], (arm, 'edit left text unchanged')
                elif route == 'null':
                    assert output == previous[arm], (arm, 'null link changed outputs')
                previous[arm] = output
                rows[arm].append({'sample': sample, 'instructions': int(counters[0]),
                                  'perf_launcher_wall_ms': elapsed, 'stderr': stderr,
                                  'output': output})
        for a, b in zip(rows['baseline'], rows['candidate']):
            assert a['output']['text_sha256'] == b['output']['text_sha256'], (route, a, b)
        medians = {arm: statistics.median(r['instructions'] for r in values) for arm, values in rows.items()}
        ratio = medians['candidate']/medians['baseline']
        report['cells'].append({'route': route, 'samples': rows, 'commands': {arm: list(map(str, cmd)) for arm, cmd in commands.items()},
                                'median_instructions': medians, 'candidate_over_baseline': ratio})
        args.report.write_text(json.dumps(report, indent=2)+'\n')
        print(f'PE/PDB {route}: {ratio:.5f}x instructions', flush=True)
    assert all(digest(Path(info['path'])) == info['sha256'] for info in report['binaries'].values())
    assert all(digest(Path(path)) == sha for path, sha in report['inputs'].items())
    report['median_instruction_limit'] = 1.01
    report['all_instruction_cells_pass'] = all(c['candidate_over_baseline'] <= 1.01 for c in report['cells'])
    args.report.write_text(json.dumps(report, indent=2)+'\n')
    if not report['all_instruction_cells_pass']:
        raise SystemExit('PE/PDB instruction limit exceeded')


if __name__ == '__main__':
    main()
