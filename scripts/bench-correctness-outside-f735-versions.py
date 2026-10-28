#!/usr/bin/env python3
"""F735 ordinary controls and equivalent explicit-version baseline controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
from bench_env import cold_link_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ['baseline', 'candidate', 'out']:parser.add_argument('--' + field, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=31)
    parser.add_argument('--runs', type=int, default=15)
    args = parser.parse_args();os.sched_setaffinity(0, {args.cpu})
    arms = {field: getattr(args, field).resolve() for field in ['baseline', 'candidate']}
    env = cold_link_environment();rng = random.Random(735);rows = [];summary = {}
    with tempfile.TemporaryDirectory(prefix='bald-f735-perf-') as directory:
        root = Path(directory);loader = next(Path('/lib64').glob('ld-linux-x86-64.so.*'))
        def checked(command):
            result = subprocess.run(list(map(str, command)), capture_output=True, env=env, timeout=90)
            assert result.returncode == 0, result.stderr
            return result
        def obj(name, source):
            path = root / (name + '.s');path.write_text(source + '\n.section .note.GNU-stack,"",@progbits\n')
            output = path.with_suffix('.o');checked(['as', path, '-o', output]);return output
        def main_object(call):
            body = 'call evaluator@PLT; mov %eax,%edi;' if call else 'mov $42,%edi;'
            return obj('main-' + str(call), '.section wsec,"aw"\n.globl executable_value\nexecutable_value: .long 6\n.text\n.globl _start\n_start: lea executable_value(%rip),%rdx; cmpl $6,(%rdx); jne 1f; ' + body + 'mov $60,%eax; syscall\n1:mov $1,%edi;mov $60,%eax;syscall')
        mains = {call: main_object(call) for call in [False, True]}
        provide = root / 'provide.ld';provide.write_text('PROVIDE(provided = 0x1234);')
        manual = root / 'manual.map';manual.write_text('V1 { global: __start_wsec; __stop_wsec; local: provided; };')
        libraries = {}
        for versioned, count in [(False, 1), (True, 1), (True, 2048)]:
            names = ('provided_impl', 'marker_begin', 'marker_end') if versioned else ('provided', '__start_wsec', '__stop_wsec')
            aliases = '.symver provided_impl,provided@@V1\n.symver marker_begin,__start_wsec@@V1\n.symver marker_end,__stop_wsec@@V1\n' if versioned else '.globl provided_impl\nprovided_impl = provided\n'
            source = '.data\n.globl ' + names[0] + '\n' + names[0] + ': .long 9\n.section wsec,"aw"\n.globl ' + ','.join(names[1:]) + '\n' + names[1] + ': .long 5\n' + names[2] + ':\n' + aliases
            target = 'provided' if versioned else 'provided_impl'
            source += '.text\n.globl evaluator\n.type evaluator,@function\nevaluator: mov ' + target + '@GOTPCREL(%rip),%rax;mov (%rax),%eax;imul $4,%eax;mov __start_wsec@GOTPCREL(%rip),%rdx;add (%rdx),%eax;ret\n'
            source += ''.join('.globl extra%d\n.type extra%d,@function\nextra%d:ret\n' % (i,i,i) for i in range(count - 1))
            provider = obj('provider-' + str(versioned) + '-' + str(count), source)
            path = root / ('lib' + str(versioned) + str(count) + '.so')
            version = root / 'library.map';version.write_text('V1 { global: provided; __start_wsec; __stop_wsec; evaluator; extra*; local: *; };')
            checked(['ld', '-shared', provider, *(['--version-script=' + str(version)] if versioned else []), '-soname', path.name, '-o', path])
            libraries[versioned, count] = path
        cells = [('plain-kept', False, 1, True, False), ('default-dropped', True, 1, False, False),
                 ('default-kept-1', True, 1, True, False), ('default-kept-2048', True, 2048, True, False),
                 ('default-kept-2048-gc', True, 2048, True, True)]
        def symbols(image):
            result = checked(['readelf', '--dyn-syms', '-W', image]).stdout.decode()
            selected = {}
            for line in result.splitlines():
                row = line.split()
                if len(row) < 8 or not row[0][:-1].isdigit():continue
                name = row[7];base = name.split('@')[0]
                if base not in ['provided', '__start_wsec', '__stop_wsec', 'V1']:continue
                if base == 'V1':name = base
                selected[name] = (row[3],row[4],row[5],row[6] if row[6] in ['ABS','UND'] else 'section')
            return selected
        for name, versioned, count, keep, gc in cells:
            hashes = {};facts = {};commands = {}
            for pair in range(args.runs):
                order = list(arms);rng.shuffle(order)
                for arm in order:
                    image = root / 'image';counters = root / 'counters'
                    equivalent_map = ['--version-script=' + str(manual)] if arm == 'baseline' and versioned and keep else []
                    flags = ['--no-fork', '--threads=1', '--strip-all', '-pie', '--dynamic-linker=' + str(loader), '-rpath', str(root),
                             *(['--gc-sections'] if gc else []), '-e', '_start', mains[keep], provide, '--no-as-needed' if keep else '--as-needed',
                             libraries[versioned,count], *equivalent_map, '-o', image]
                    command = ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counters, '--', arms[arm], *flags]
                    checked(command)
                    instructions = sum(int(line.split(',')[0]) for line in counters.read_text().splitlines() if ',instructions:u,' in line)
                    assert instructions > 0
                    result = subprocess.run([image], capture_output=True, env=env);assert result.returncode == 42, (name,arm,result.returncode,result.stderr)
                    facts[arm] = symbols(image);hashes[arm] = hashlib.sha256(image.read_bytes()).hexdigest();commands[arm] = list(map(str, flags))
                    if versioned and keep:
                        assert '__start_wsec@@V1' in facts[arm] and 'V1' in facts[arm] and 'provided' not in facts[arm], facts
                    rows.append({'cell':name,'pair':pair,'arm':arm,'instructions':instructions,'returncode':42})
                    image.unlink()
            assert facts['baseline'] == facts['candidate'], (name,facts)
            if not versioned or not keep:assert hashes['baseline'] == hashes['candidate'], (name,hashes)
            before = statistics.median(r['instructions'] for r in rows if r['cell']==name and r['arm']=='baseline')
            after = statistics.median(r['instructions'] for r in rows if r['cell']==name and r['arm']=='candidate')
            summary[name] = {'baseline_median':before,'candidate_median':after,'change_percent':100*(after/before-1),
                             'equivalent_manual_version_control':versioned and keep,'matching_dynamic_symbol_contract':True,
                             'byte_identical':hashes['baseline']==hashes['candidate'],'native_exit':42,'flags':commands}
    report = {'baseline_source':'0d9da5dff','sha256':{arm:hashlib.sha256(path.read_bytes()).hexdigest() for arm,path in arms.items()},
              'cpu':args.cpu,'pairs':args.runs,'counter':'instructions:u','rows':rows,'summary':summary,
              'enabled_equivalence':'The old linker receives an explicit V1 marker version script and local PROVIDE, producing the same runtime42 and dynamic symbol/version contract as automatic GNU inheritance. Both arms strip ordinary symbols.'}
    args.out.parent.mkdir(parents=True,exist_ok=True);args.out.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(summary,indent=2))


if __name__ == '__main__':main()
