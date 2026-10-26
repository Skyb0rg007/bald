#!/usr/bin/env python3
"""Paired instruction work for implicit INPUT path and literal registration preparation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--count', type=int, default=1000)
    parser.add_argument('--valgrind', default='/workspace/tooling/valgrind/usr/bin/valgrind')
    args = parser.parse_args()
    assert args.count > 0
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    valgrind_lib = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if valgrind_lib.is_dir():
        os.environ.setdefault('VALGRIND_LIB', str(valgrind_lib))
    report = dict(purpose='bounded instruction-work diagnostic; wall times are not a latency ranking',
                  runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  count=args.count, binaries={}, cases=[])
    binaries = {}
    for arm, binary in [('baseline', args.baseline), ('candidate', args.candidate)]:
        directory = work/arm
        directory.mkdir()
        binaries[arm] = directory/'ld'
        binaries[arm].symlink_to(binary.resolve())
        report['binaries'][arm] = dict(path=str(binary.resolve()), sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    (work/'entry.s').write_text('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
    (work/'piece.s').write_text('.section .tag,"a"\n.byte 7\n')
    for source in ['entry', 'piece']:
        subprocess.run(['clang', '-c', source+'.s', '-o', source+'.o'], cwd=work, check=True)
    names = [f'piece-{n:04}.o' for n in range(args.count)]
    for name in names:
        shutil.copyfile(work/'piece.o', work/name)
    inputs = 'INPUT('+ ' '.join('"'+name+'"' for name in names) + ')\n'
    bodies = {
        'implicit-inputs': '*(.tag)',
        'implicit-literals': ' '.join('"'+name+'"(.tag)' for name in names),
        # The baseline already needs an address pass. This isolates repeated
        # augmentation membership checks from enabling a new layout path.
        'positional-assignments': ' '.join(f'a{n} = .;' for n in range(args.count))+' *(.tag)',
    }
    for case, body in bodies.items():
        script = case+'.ld'
        content = inputs+'SECTIONS { .text 0x400000 : { *(.text) } .chosen 0x600000 : { '+body+' } }\n'
        (work/script).write_text(content)
        for retained in [False, True]:
            cell = dict(name=case, retained=retained, script_sha256=hashlib.sha256(content.encode()).hexdigest(),
                        instructions={}, milliseconds={}, commands={})
            commands, environments = {}, {}
            for arm, binary in binaries.items():
                output = work/arm/'out'
                commands[arm] = [str(binary), '--no-fork', '--threads=1',
                                 *(['--incremental'] if retained else []), script, 'entry.o', '-e', '_start', '-o', str(output)]
                environments[arm] = dict(os.environ, BALD_CACHE=str(output)+'.cache' if retained else 'off')
                cell['commands'][arm] = commands[arm]
                subprocess.run(commands[arm], cwd=work, env=environments[arm], check=True, capture_output=True)
                cell['instructions'][arm], cell['milliseconds'][arm] = [], []
            for pair in range(3):
                for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                    profile = work/f'{case}-{retained}-{pair}-{arm}.callgrind'
                    argv = [args.valgrind, '--tool=callgrind', '--quiet', '--callgrind-out-file='+str(profile), *commands[arm]]
                    subprocess.run(argv, cwd=work, env=environments[arm], check=True, capture_output=True, timeout=120)
                    count = int(next(line.split()[1] for line in profile.read_text().splitlines() if line.startswith('summary:')))
                    cell['instructions'][arm].append(count)
                    start = time.perf_counter_ns()
                    subprocess.run(commands[arm], cwd=work, env=environments[arm], check=True, capture_output=True)
                    cell['milliseconds'][arm].append((time.perf_counter_ns()-start)/1e6)
            outputs = [work/arm/'out' for arm in binaries]
            assert outputs[0].read_bytes() == outputs[1].read_bytes(), (case, retained)
            for output in outputs:
                assert subprocess.run([output], timeout=10).returncode == 7
            cell['output_sha256'] = hashlib.sha256(outputs[0].read_bytes()).hexdigest()
            cell['instruction_delta_percent'] = 100*(statistics.median(cell['instructions']['candidate'])/statistics.median(cell['instructions']['baseline'])-1)
            report['cases'].append(cell)
            (work/'summary.json').write_text(json.dumps(report, indent=2)+'\n')
            print(case, retained, cell['instruction_delta_percent'], flush=True)


if __name__ == '__main__':
    main()
