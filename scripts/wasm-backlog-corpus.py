#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build persistent Wasm performance fixtures, then compare matched linker inputs.

Run --prepare separately from measurement; pin the measuring process with taskset.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from reference_lld import linker_version, reference_lld
from wasm_measure import measure

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--directory', type=Path, required=True)
p.add_argument('--prepare', action='store_true')
p.add_argument('--scale', type=int, default=1, help='Multiply generated C object counts during preparation')
p.add_argument('--before', type=Path)
p.add_argument('--after', type=Path)
p.add_argument('--report', type=Path)
p.add_argument('--case', action='append')
p.add_argument('--samples', type=int, default=7)
p.add_argument('--rss-samples', type=int, default=7)
p.add_argument('--threads', type=int, default=2)
p.add_argument('--wasm-ld', type=Path, help='wasm-ld capturing the Rust case during --prepare '
               '(default: the pinned toolchain\'s, scripts/reference_lld.py)')
a = p.parse_args()
if a.scale < 1:
    p.error('--scale must be positive')
d = a.directory.resolve()
d.mkdir(parents=True, exist_ok=True)
manifest = d/'manifest.json'
env = {**os.environ, 'RAYON_NUM_THREADS': str(a.threads), 'LC_ALL': 'C'}

def run(args):
    subprocess.run([str(x) for x in args], check=True, env=env)

def save_cases(cases):
    for case in cases:
        case['input_sha256'] = {arg: hashlib.sha256(Path(arg).read_bytes()).hexdigest()
                                for arg in case['arguments'] if Path(arg).is_file()}
    manifest.write_text(json.dumps(cases, indent=2)+'\n')

if a.prepare:
    cases = []
    for case, units, count, depth, extra in [
        ('dense', 8, 2000, 1999, []), ('mostly-dead', 8, 4000, 8, []),
        ('many-small', 256, 32, 31, []), ('debug', 8, 2000, 1999, ['-g']),
        ('memory64', 8, 2000, 1999, ['--target=wasm64']),
        ('partial', 8, 2000, 1999, []),
        ('shared', 8, 2000, 1999, ['-fPIC']),
    ]:
        if a.case and case not in a.case:
            continue
        units *= a.scale
        folder = d/case
        folder.mkdir(exist_ok=True)
        objects = []
        for unit in range(units):
            source = folder/f'{unit}.c'
            lines = []
            for i in range(count):
                previous = f'f{unit}_{i-1}()' if i else '0'
                lines.append(f'int d{unit}_{i}={i}; __attribute__((noinline)) '
                             f'int f{unit}_{i}(void){{return d{unit}_{i}+{previous};}}')
            if unit == 0:
                lines.extend(f'extern int f{other}_{depth}(void);' for other in range(1, units))
                lines.append('int result(void){return '+'+'.join(f'f{other}_{depth}()' for other in range(units))+';}')
            source.write_text('\n'.join(lines))
            obj = source.with_suffix('.o')
            run(['/usr/bin/clang-18', '--target=wasm32', '-O1', '-ffunction-sections',
                 '-fdata-sections', *extra, '-c', source, '-o', obj])
            objects.append(str(obj))
        flags = ['--no-entry', '--export=result', '-O2']
        if case == 'partial': flags = ['-r']
        if case == 'memory64': flags += ['-mwasm64']
        if case == 'shared': flags += ['--shared', '--Bsymbolic']
        cases.append({'case': case, 'arguments': [*flags, *objects],
                      'expected': units*depth*(depth+1)//2})
    # A std-using Rust library exercises the actual Rust compiler/runtime archive
    # graph (formatting, collections, sorting and allocation), not generated C.
    if a.case and 'rust' not in a.case:
        save_cases(cases)
        sys.exit(0)
    folder = d/'rust'
    folder.mkdir(exist_ok=True)
    source = folder/'workload.rs'
    source.write_text('''use std::collections::BTreeMap;
#[no_mangle] pub extern "C" fn result() -> i32 {
    let mut words = BTreeMap::new();
    for n in (0..128).rev() { words.insert(format!("key-{n:04}"), n); }
    let mut values: Vec<_> = words.values().copied().collect();
    values.sort_unstable(); values.iter().sum::<i32>()
}
''')
    wasm_ld = str(a.wasm_ld or reference_lld('wasm-ld'))
    wrapper = folder/'capture.py'
    wrapper.write_text(f'#!{sys.executable}\n' + '''import json, pathlib, shutil, sys, os
folder=pathlib.Path(__file__).parent
args=sys.argv[1:]
for i,arg in enumerate(args):
    path=pathlib.Path(arg)
    if path.is_file() and path.suffix in ('.o','.rlib'):
        dest=folder/(str(i)+'-'+path.name)
        shutil.copy2(path,dest);args[i]=str(dest)
(folder/'arguments.json').write_text(json.dumps(args))
os.execv(WASM_LD,[WASM_LD,*args])
'''.replace('WASM_LD', repr(wasm_ld)))
    wrapper.chmod(0o755)
    run(['rustc', '--target=wasm32-unknown-unknown', '--crate-type=cdylib', '-Copt-level=2',
         '-Cdebuginfo=1', '-Clinker='+str(wrapper), source, '-o', folder/'original.wasm'])
    args = json.loads((folder/'arguments.json').read_text())
    i = args.index('-o'); del args[i:i+2]
    cases.append({'case': 'rust', 'arguments': args, 'expected': 8128,
                  'capture_wasm_ld': {'path': wasm_ld, 'version': linker_version(wasm_ld)}})
    save_cases(cases)
    sys.exit(0)
if not all((a.before, a.after, a.report)):
    p.error('measurement requires --before, --after and --report')
tools = {'before': a.before.resolve(), 'after': a.after.resolve()}
report = {'samples': a.samples, 'rss_samples': a.rss_samples, 'threads': a.threads,
          'cpu_affinity': sorted(os.sched_getaffinity(0)), 'scope': 'warm inputs, fresh output; separate counters, time, RSS',
          'binary_sha256': {k: hashlib.sha256(v.read_bytes()).hexdigest() for k,v in tools.items()}, 'cases': []}
for case in json.loads(manifest.read_text()):
    if a.case and case['case'] not in a.case: continue
    for path, digest in case['input_sha256'].items():
        assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest, path
    output = d/'measured.wasm'
    args = [*case['arguments'], '--threads='+str(a.threads), '-o', str(output)]
    commands = {k: [str(v), *args] for k,v in tools.items()}
    hashes = {}
    map_hashes = {}
    for name, command in commands.items():
        run(command)
        hashes[name] = hashlib.sha256(output.read_bytes()).hexdigest()
        for arg in args:
            if arg.startswith('-Map='): map_hashes[name] = hashlib.sha256(Path(arg[5:]).read_bytes()).hexdigest()
        runtime = output
        if case['case'] == 'partial' or case.get('partial'):
            runtime = d/'partial-final.wasm'
            run([tools[name], '--threads='+str(a.threads), '--no-entry', '--export=result', output, '-o', runtime])
        if case['case'] not in ('memory64', 'shared'):
            run(['node', '-e', 'WebAssembly.instantiate(require("fs").readFileSync(process.argv[1]),'+case.get('imports','{}')+').then(({instance})=>{if(instance.exports.result()!==Number(process.argv[2]))process.exit(1)}).catch(e=>{console.error(e);process.exit(1)})', runtime, case['expected']])
    assert hashes['before'] == hashes['after'], (case['case'], hashes)
    assert len(set(map_hashes.values())) <= 1, map_hashes
    result = measure(commands, output, a.samples, env, rss_samples=a.rss_samples)
    report['cases'].append({**case, 'output_sha256': hashes, 'results': result})
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(json.dumps(report, indent=2)+'\n')
    print(case['case'], {k: {m:v for m,v in r.items() if m.startswith('median_')} for k,r in result.items()}, flush=True)
