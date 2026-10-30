#!/usr/bin/env python3
"""Matched instruction-count controls for ELF correctness repairs F1453–F1461."""
import os, pathlib, subprocess, re, json, statistics, hashlib, argparse
parser = argparse.ArgumentParser(description='Matched ELF correctness performance controls (F1453–F1461)')
parser.add_argument('--baseline', type=pathlib.Path, required=True)
parser.add_argument('--candidate', type=pathlib.Path, required=True)
parser.add_argument('--output', type=pathlib.Path, required=True)
parser.add_argument('--valgrind', default='valgrind')
parser.add_argument('--baseline-revision', default='unspecified')
args = parser.parse_args()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=True)
bench = root / 'bench'
bench.mkdir(exist_ok=True)
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
env = os.environ.copy()
env.update(BALD_CACHE='off', RAYON_NUM_THREADS='1')
vg = args.valgrind

def run(cmd):
    return subprocess.run(list(map(str, cmd)), env=env, capture_output=True, check=True)

def assemble(name, text):
    s = bench / (name + '.s')
    s.write_text(text)
    o = s.with_suffix('.o')
    run(['as', s, '-o', o])
    return o
entry = '.text\n.globl _start\n_start: mov $60,%eax\n mov $42,%edi\n syscall\n'
plain = assemble('plain', entry + '.data\n.quad 7\n.bss\n.zero 64\n')
eh = assemble('eh', entry + '\n'.join((f'.globl f{i}\n.type f{i},@function\nf{i}:\n.cfi_startproc\nnop\nret\n.cfi_endproc' for i in range(2048))))
insert = assemble('insert', entry + '.section .rodata,"a"\n.byte 9\n.section .foo,"a"\n.byte 1\n.data\n.byte 7\n.bss\n.zero 3\n')
script = bench / 'insert.ld'
script.write_text('SECTIONS { __s = .; .myins : { *(.foo) } } INSERT BEFORE .data;')
labels = '\n'.join((f'.globl v{i}\n.type v{i},@object\nv{i}: .quad {i}' for i in range(256)))
provider = assemble('provider', '.data\n' + labels)
dso = bench / 'lib.so'
run(['ld', '-shared', provider, '-o', dso])
consumer = assemble('consumer', entry + '.data\n' + labels)
cases = {'ordinary': [plain], 'pic-cfi': ['-pie', '--eh-frame-hdr', eh], 'dso-types': [consumer, dso], 'insert-leading': ['-T', script, insert]}
for target, instruction in [('aarch64-linux-gnu', 'ret'), ('riscv64-linux-gnu', 'ret')]:
    src = bench / (target + '.s')
    src.write_text('.text\n.globl _start\n_start: ' + instruction + '\n' + '\n'.join((f'.globl f{i}\n.type f{i},@function\nf{i}:\n.cfi_startproc\n{instruction}\n.cfi_endproc' for i in range(2048))))
    obj = src.with_suffix('.o')
    run(['clang', f'--target={target}', '-c', src, '-o', obj])
    cases[target + '-cfi'] = ['-pie', '--eh-frame-hdr', obj]
report = {'profile': 'ci-test optimized, same profile for both arms', 'counter': 'Callgrind Ir', 'repeats': 3, 'baseline_revision': args.baseline_revision, 'binaries': {arm: hashlib.sha256(path.read_bytes()).hexdigest() for arm, path in [('base', args.baseline), ('cand', args.candidate)]}, 'cases': []}
for arm in ['base', 'cand']:
    d = bench / arm
    d.mkdir(exist_ok=True)
    link = d / 'ld'
    link.unlink(missing_ok=True)
    link.symlink_to((args.baseline if arm == 'base' else args.candidate).resolve())
for name, args in cases.items():
    row = {'name': name, 'instructions': {}, 'output_sha256': {}, 'wall_seconds': {}}
    for arm in ['base', 'cand']:
        cmd = [bench / arm / 'ld', '--no-fork', '--threads=1', '--build-id=none', *args, '-o', bench / arm / 'out']
        values = []
        for sample in range(3):
            data = bench / f'{name}-{arm}-{sample}.callgrind'
            run([vg, '--tool=callgrind', '--cache-sim=no', '--branch-sim=no', f'--callgrind-out-file={data}', *cmd])
            values.append(int(re.search('^summary: (\\d+)', data.read_text(), re.M).group(1)))
        row['instructions'][arm] = values
        row['output_sha256'][arm] = hashlib.sha256((bench / arm / 'out').read_bytes()).hexdigest()
        times = []
        import time
        for sample in range(21):
            start = time.perf_counter()
            run(cmd)
            times.append(time.perf_counter() - start)
        row['wall_seconds'][arm] = times
    if name != 'insert-leading':
        assert row['output_sha256']['base'] == row['output_sha256']['cand'], (name, row['output_sha256'])
    row['instruction_change_percent'] = 100 * (statistics.median(row['instructions']['cand']) / statistics.median(row['instructions']['base']) - 1)
    report['cases'].append(row)
    (root / 'performance.json').write_text(json.dumps(report, indent=2) + '\n')
    print(name, row['instruction_change_percent'], flush=True)
report['under_one_percent_in_all_cells'] = all((row['instruction_change_percent'] < 1 for row in report['cases']))
(root / 'performance.json').write_text(json.dumps(report, indent=2) + '\n')
