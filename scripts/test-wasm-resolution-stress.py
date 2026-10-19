#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Seeded archive/resolution differential checks with an independent value oracle.

Freestanding wasm32/64, native/full/ThinLTO, and both directions of partial-link
interoperability. Artifacts and commands remain in --directory for reproduction.
"""
import argparse
import json
import os
from pathlib import Path
import random
import re
import runpy
import subprocess

shared = runpy.run_path(str(Path(__file__).with_name('test-wasm-applications.py')))
run, digest = shared['run'], shared['digest']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('clang', 'ar', 'reference', 'backend', 'node', 'directory'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--linker', type=Path, action='append', required=True)
    p.add_argument('--seeds', type=int, default=8)
    a = p.parse_args()
    if a.seeds < 1: p.error('--seeds must be positive')
    d = a.directory.resolve(); d.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, 'RAYON_NUM_THREADS': '2'}
    env.pop('BALD_LTO_ADAPTER', None)
    linkers = [a.reference.absolute(), *(x.resolve() for x in a.linker)]
    report = {'status': 'running', 'seeds': a.seeds, 'runs': [], 'negative_controls': [], 'sources': {}, 'archive_orders': [],
              'clang': run([a.clang.resolve(), '--version'], env, d/'clang.log'),
              'linkers': {str(x): digest(x) for x in linkers}}
    report['node'] = run([a.node.resolve(), '--version'], env, d/'node.log')
    report['script_sha256'] = digest(Path(__file__).resolve())
    manifest = a.backend.resolve()/'backend.json'
    identity = json.loads(manifest.read_text())
    report['backend'] = {'manifest': identity, 'sha256': {k: digest(manifest.parent/identity[k]) for k in ('library', 'helper')}}
    js = d/'run.js'
    js.write_text("const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync(process.argv[2]));const i=new WebAssembly.Instance(m,{});const r=i.exports.result();if(r!==Number(process.argv[3]))throw Error(`${r} != ${process.argv[3]}`);console.log(r);\n")
    def save(): (d/'results.json').write_text(json.dumps(report, indent=2)+'\n')
    save()
    for seed in range(a.seeds):
        rng = random.Random(seed)
        source = d/f'seed-{seed}'; source.mkdir(exist_ok=True)
        count = 12; values = []; units = []
        for n in range(count):
            deps = rng.sample(range(n), min(n, rng.randrange(1, 4)))
            value = rng.randrange(1, 32); values.append(value+sum(values[i] for i in deps))
            body = ''.join(f'extern int f{i}(void);\n' for i in deps)
            body += f'extern int common; int f{n}(void) {{ return {value}'+''.join(f'+f{i}()' for i in deps)+'; }\n'
            path = source/f'f{n}.c'; path.write_text(body); units.append(path)
        roots = rng.sample(range(count), 4)
        weak_values = [rng.randrange(1, 50), rng.randrange(51, 100)]
        rng.shuffle(weak_values)
        extras = {
            'weak0': f'__attribute__((weak)) int weak(void){{return {weak_values[0]};}}\n__attribute__((weak)) int choice(void){{return -1000;}}',
            'weak1': f'__attribute__((weak)) int weak(void){{return {weak_values[1]};}}',
            'strong': 'int choice(void){return 42;} int common=0;',
            'wrapped': 'int wrapped(int x){return x*3;}',
            'wrapper': 'extern int __real_wrapped(int); int __wrap_wrapped(int x){return __real_wrapped(x)+7;}',
            'root': ''.join(f'extern int f{i}(void);\n' for i in roots)+
                    'extern int choice(void),weak(void),wrapped(int); extern int common;\n'+
                    'static int (*volatile table[])(void)={'+','.join(f'f{i}' for i in roots)+'};\n'+
                    'int result(void){common=11;int s=common+choice()+weak()+wrapped(5);for(int i=0;i<4;i++)s+=table[i]();return s;}',
            # This archive member must remain unselected: it duplicates result.
            'dead': 'int result(void){return -1;} int unrelated(void){return -2;}',
        }
        for name, code in extras.items(): (source/(name+'.c')).write_text(code+'\n')
        expected = 11+42+weak_values[0]+22+sum(values[i] for i in roots)
        report['sources'][str(seed)] = {'sha256': {x.name: digest(x) for x in source.glob('*.c')},
                                        'roots': roots, 'weak_values': weak_values, 'expected': expected}
        for width in (32, 64):
            for mode in ('native', 'full', 'thin'):
                work = source/f'{width}-{mode}'; work.mkdir(exist_ok=True)
                flags = [f'--target=wasm{width}-unknown-unknown', '-O2',  '-ffunction-sections', '-fdata-sections']
                if mode != 'native': flags += ['-flto='+mode]
                for path in [*units, *(source/(n+'.c') for n in extras)]:
                    run([a.clang.resolve(), *flags, '-c', path, '-o', work/(path.stem+'.o')], env, work/(path.stem+'-compile.log'))
                order = list(range(count)); rng.shuffle(order)
                archives = []
                for index in range(2):
                    archive = work/f'group{index}.a'; archive.unlink(missing_ok=True)
                    members = [work/f'f{i}.o' for i in order[index::2]]
                    if index == 0: members += [work/'dead.o']
                    run([a.ar.resolve(), 'rcs', archive, *members], env, work/f'archive{index}.log'); archives.append(archive)
                rng.shuffle(archives)
                report['archive_orders'].append({'seed': seed, 'width': width, 'mode': mode,
                    'members': order, 'archives': [x.name for x in archives]})
                inputs = [work/(n+'.o') for n in ('root','weak0','weak1','strong','wrapped','wrapper')]+archives
                options = ['--no-entry', '--export=result', '--wrap=wrapped', '--threads=2', '--thinlto-jobs=2']
                options += ['-m', f'wasm{width}']
                def link(which, args, label, wrap=True):
                    backend = ['--lto-backend='+str(a.backend.resolve())] if which else []
                    selected_options = options if wrap else [x for x in options if x != '--wrap=wrapped']
                    return run([linkers[which], *selected_options, *backend, *args], env, work/(label+'.log'))
                variants = [('lld-direct', 0, None)]
                for which in range(1, len(linkers)):
                    variants += [(f'{which}-direct', which, None), (f'{which}-partial', which, which),
                                 (f'{which}-lld-partial', which, 0), (f'{which}-to-lld', 0, which)]
                for label, final, partial in variants:
                    selected = inputs
                    if partial is not None:
                        combined = work/(label+'.o')
                        link(partial, ['-r', *inputs, '-o', combined], label+'-partial')
                        selected = [combined]
                    output = work/(label+'.wasm')
                    # Apply wrapping exactly once: partial output has already rewritten calls.
                    link(final, [*selected, '-o', output], label+'-final', wrap=partial is None)
                    result = run([a.node.resolve(), js, output, str(expected)], env, work/(label+'-runtime.log'))
                    report['runs'].append({'seed': seed, 'width': width, 'mode': mode, 'variant': label, 'expected': expected, 'actual': int(result), 'sha256': digest(output)})
                    save()
                for which in range(len(linkers)):
                    command = [linkers[which], *options, *(['--lto-backend='+str(a.backend.resolve())] if which else []), *inputs, work/'dead.o', '-o', work/f'duplicate-{which}.wasm']
                    result = subprocess.run(list(map(str, command)), env=env, capture_output=True, text=True, timeout=300)
                    (work/f'duplicate-{which}.log').write_text(json.dumps(list(map(str,command)))+'\n'+result.stdout+result.stderr)
                    assert result.returncode != 0 and re.search(r'duplicate (?:lto )?symbol:?\s+result', result.stderr.lower()), result.stderr
                    report['negative_controls'].append({'seed': seed, 'width': width, 'mode': mode, 'linker': which, 'exit': result.returncode, 'diagnostic': result.stderr.strip()})
                save(); print(f'PASS seed={seed} wasm{width} {mode}', flush=True)
    assert len(report['runs']) == a.seeds*6*(1+4*len(a.linker))
    assert len(report['negative_controls']) == a.seeds*6*len(linkers)
    report['status'] = 'passed'; save()
    print(f"PASS {len(report['runs'])} runtime checks, {len(report['negative_controls'])} duplicate controls")


if __name__ == '__main__': main()
