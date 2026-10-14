#!/usr/bin/env python3
"""Build core fixtures for prepare-wasm-scorecard.py and the CI smoke test.

Requires LLVM Wasm tools and Node; Rust's installed wasm32-unknown-unknown
standard library is used when --rustc is supplied. --lto adds matching-reader
full/ThinLTO fixtures; the standard preparer always requests both and Rust.
This low-level builder alone does not produce a complete scorecard.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

import bench_env
from reference_lld import reference_lld
from script_support import sha256_file as digest

ROOT = Path(__file__).resolve().parent


def executable(value):
    path = shutil.which(str(value))
    if path is None:
        raise ValueError(f'missing executable: {value}')
    return str(Path(path).absolute())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--clang', default='clang-18')
    p.add_argument('--cxx', default='clang++-18')
    p.add_argument('--ar', default='llvm-ar-18')
    p.add_argument('--lld', default=None,
                   help='reference wasm-ld (default: the pinned toolchain\'s, scripts/reference_lld.py)')
    p.add_argument('--node', default='node')
    p.add_argument('--rustc', help='include captured Rust std/collections; requires the installed Wasm target')
    p.add_argument('--bald', type=Path)
    p.add_argument('--bald-backend', type=Path, help='matching packaged LLVM backend for --lto')
    p.add_argument('--wild', type=Path)
    p.add_argument('--arms', type=Path, help='JSON arm dictionary, or existing manifest containing arms; exact commands and environment')
    p.add_argument('--scale', type=int, default=1, help='scale generated code and object counts; default is a bounded core corpus')
    p.add_argument('--lto', action='store_true', help='add full/ThinLTO inputs compiled by --clang')
    a = p.parse_args()
    a.lld = a.lld or reference_lld('wasm-ld')
    if a.scale < 1:
        p.error('--scale must be positive')
    if a.arms and any((a.bald, a.wild, a.bald_backend)):
        p.error('--arms cannot be combined with linker path flags')
    tools = {name: executable(getattr(a, name)) for name in ['clang', 'cxx', 'ar', 'lld', 'node']}
    if a.rustc:
        tools['rustc'] = executable(a.rustc)
    if a.arms:
        config = json.loads(a.arms.read_text())
        arms = config.get('arms', config)
    else:
        if not a.bald:
            p.error('--bald or --arms is required')
        arms = {'bald': {'command': [executable(a.bald)]}, 'lld': {'command': [tools['lld']]}}
        if a.bald_backend:
            arms['bald']['command'].append('--lto-backend='+str(a.bald_backend.resolve()))
            arms['bald']['fingerprint_files'] = [str(path.resolve()) for path in a.bald_backend.iterdir() if path.is_file()]
        if a.wild:
            arms['wild'] = {'command': [executable(a.wild), '-flavor', 'wasm', '--no-fork'],
                            'environment': {'WILD_EXPERIMENTAL_PLATFORMS': '1'},
                            'omit_arguments': ['--strip-debug']}
    d = a.directory.resolve()
    d.mkdir(parents=True)  # A corpus is immutable once prepared.
    env = bench_env.controlled_environment()
    commands, cases = [], []
    inputs = {str(path): digest(path) for path in [Path(__file__).resolve(), ROOT/'bench_env.py',
              ROOT/'fixtures/wasm-bench/check.cjs', ROOT/'fixtures/wasm-bench/check-partial.py',
              ROOT/'fixtures/wasm-bench/check-dylink.cjs',
              *map(Path, tools.values())]}
    if a.arms:
        inputs[str(a.arms.resolve())] = digest(a.arms)

    def run(command):
        command = list(map(str, command))
        commands.append(command)
        result = subprocess.run(command, env=env, capture_output=True, text=True)
        with (d/'build.log').open('a') as log:
            log.write(json.dumps(command)+'\n'+result.stdout+result.stderr)
        if result.returncode:
            raise RuntimeError(f'preparation failed; see {d / "build.log"}: {result.stderr[-3000:]}')

    def compile_(name, source, flags=(), cpp=False):
        path = d/(name+('.cc' if cpp else '.c'))
        path.write_text(source+'\n')
        output = path.with_suffix('.o')
        run([tools['cxx' if cpp else 'clang'], '--target=wasm32', '-O2', '-ffunction-sections', '-fdata-sections',
             *flags, '-c', path, '-o', output])
        inputs[str(path)] = digest(path)
        inputs[str(output)] = digest(output)
        return str(output)

    def add(name, objects, expected=42, flags=(), family='code', language='C', width=32,
            mode='native', debug='forbid'):
        arguments = ['--no-entry', '--export=result', '--gc-sections', '--stack-first',
                     *([] if debug == 'require' else ['--strip-debug']), *flags, *objects]
        if mode == 'shared-library':
            arguments.remove('--stack-first')
        if mode == 'relocatable':
            arguments = ['-r', '--strip-debug', *objects]
        if width == 64:
            arguments.append('-mwasm64')
        check = [tools['node'], str(ROOT/'fixtures/wasm-bench/check.cjs'), '{output}', str(expected)]
        if mode == 'relocatable':
            check = [sys.executable, str(ROOT/'fixtures/wasm-bench/check-partial.py'), tools['lld'],
                     tools['node'], str(ROOT/'fixtures/wasm-bench/check.cjs'), '{output}', str(expected)]
        if mode == 'shared-library':
            check[1] = str(ROOT/'fixtures/wasm-bench/check-dylink.cjs')
        cases.append({'name': name, 'arguments': {arm: [*[arg for arg in arguments if arg not in config.get('omit_arguments', [])],
                                                      '--threads={threads}'] for arm, config in arms.items()},
                      'checks': [{'command': check, 'stdout': str(expected)+'\n'}], 'debug_policy': debug,
                      'metadata': {'family': family, 'language': language, 'width': width, 'mode': mode,
                                   'population': 'generated-unclassified', 'scale': a.scale}})

    tiny = compile_('startup', 'int result(void){return 42;}')
    add('core-startup', [tiny], family='startup')
    dense = []
    for unit in range(8*a.scale):
        source = '\n'.join(f'volatile int d{unit}_{i}={i}; __attribute__((noinline)) int f{unit}_{i}(void){{return d{unit}_{i};}}'
                           for i in range(256))
        source += f'\nint unit{unit}(void){{return '+'+'.join(f'f{unit}_{i}()' for i in range(256))+';}'
        dense.append(compile_(f'dense-{unit}', source))
    root_source = '\n'.join(f'extern int unit{i}(void);' for i in range(8*a.scale))
    root_source += '\nint result(void){return '+'+'.join(f'unit{i}()' for i in range(8*a.scale))+';}'
    root = compile_('dense-root', root_source)
    expected = 8*a.scale*255*256//2
    add('core-dense', [root, *dense], expected)
    add('core-relocatable', [root, *dense], expected, mode='relocatable')
    dead_root = compile_('dead-root', 'extern int f0_1(void); int result(void){return f0_1();}')
    add('core-gc-heavy', [dead_root, *dense], 1, family='garbage-collection')
    for size in [1, 16]:
        obj = compile_(f'data-{size}mib', f'volatile unsigned char data[{size*1024*1024}]={{42}}; int result(void){{return data[0];}}')
        add(f'core-data-{size}mib', [obj], family='data')
    debug_dense = [compile_(f'debug-dense-{i}', (d/f'dense-{i}.c').read_text(), ['-g'])
                   for i in range(8*a.scale)]
    for mode in ['full', 'stripped']:
        obj = compile_(f'debug-{mode}', root_source, ['-g'])
        add('core-debug-'+mode, [obj, *debug_dense], expected, family='debug', debug='require' if mode == 'full' else 'forbid')
    add('core-compressed-relocations', [root, *dense], expected, flags=['--compress-relocations'], family='relocations')
    pointer = compile_('function-pointers', '\n'.join(f'extern int unit{i}(void);' for i in range(8*a.scale))+
                       '\nint (*volatile functions[])(void)={'+','.join(f'unit{i}' for i in range(8*a.scale))+
                       '}; int result(void){int n=0; for(int i=0;i<'+str(8*a.scale)+';i++)n+=functions[i]();return n;}')
    add('core-function-pointers', [pointer, *dense], expected, family='relocations')
    objects = [compile_(f'small-{i}', f'int member{i}(void){{return {i+1};}}') for i in range(100*a.scale)]
    archive = d/'members.a'
    run([tools['ar'], 'rcs', archive, *objects])
    inputs[str(archive)] = digest(archive)
    thin_archive = d/'thin-members.a'
    run([tools['ar'], 'rcsT', thin_archive, *objects])
    inputs[str(thin_archive)] = digest(thin_archive)
    for percent in [1, 25, 100]:
        count = percent*a.scale
        source = '\n'.join(f'extern int member{i}(void);' for i in range(count))
        source += '\nint result(void){return '+'+'.join(f'member{i}()' for i in range(count))+';}'
        obj = compile_(f'archive-root-{percent}', source)
        add(f'core-archive-{percent}pct', [obj, str(archive)], count*(count+1)//2, family='archive')
        if percent in [1, 100]:
            add(f'core-thin-archive-{percent}pct', [obj, str(thin_archive)], count*(count+1)//2, family='thin-archive')
        if percent == 100:
            add('core-many-small', [obj, *objects], count*(count+1)//2, family='many-small')
    cpp = [compile_(f'cpp-templates-{i}', 'template<int N> __attribute__((noinline)) int f(int x){return f<N-1>(x)+1;}\n'
                    f'template<> inline int f<0>(int x){{return x;}} extern "C" int cpp{i}(){{return f<128>(42)-128;}}', cpp=True)
           for i in range(2)]
    cpp_root = compile_('cpp-root', 'extern int cpp0(void),cpp1(void);int result(void){return cpp0()+cpp1();}')
    add('core-cpp-templates', [cpp_root, *cpp], 84, language='C++', family='templates-comdat')
    shared = compile_('shared-memory', 'int result(void){return 42;}', ['-matomics', '-mbulk-memory'])
    add('core-shared-memory', [shared], flags=['--shared-memory', '--max-memory=16777216'], family='shared-memory')
    pic = compile_('shared-library', 'volatile int value=42; int result(void){return value;}', ['-fPIC'])
    add('core-shared-library', [pic], flags=['--shared', '--export=__wasm_call_ctors'], family='dynamic-linking', mode='shared-library')
    memory64 = compile_('memory64', 'volatile int values[1024]={42}; int result(void){return values[0];}', ['--target=wasm64'])
    add('core-memory64', [memory64], width=64, family='memory64')
    if a.lto:
        for mode in ['full', 'thin']:
            objects = [compile_(f'lto-{mode}-{i}', (d/f'dense-{i}.c').read_text(), ['-flto='+mode])
                       for i in range(8*a.scale)]
            obj = compile_('lto-root-'+mode, root_source, ['-flto='+mode])
            add('core-lto-'+mode, [obj, *objects], expected, mode=mode+'-lto', family='lto')
    if a.rustc:
        folder = d/'rust'
        folder.mkdir()
        source = folder/'collections.rs'
        source.write_text('use std::collections::BTreeMap;\n#[no_mangle] pub extern "C" fn result()->i32 {\n'
                          'let mut map=BTreeMap::new();for n in (0..128).rev(){map.insert(format!("key-{n:04}"),n);}'
                          'let mut values:Vec<_>=map.values().copied().collect();values.sort_unstable();values.iter().sum()}\n')
        wrapper = folder/'capture.py'
        wrapper.write_text('#!'+sys.executable+'\nimport json,os,sys,shutil\nfrom pathlib import Path\n'
                           'folder=Path(__file__).parent\nargs=sys.argv[1:]\n'
                           'for i,arg in enumerate(args):\n p=Path(arg)\n if p.is_file() and p.suffix in (".o",".rlib"):\n'
                           '  dest=folder/(str(i)+"-"+p.name);shutil.copy2(p,dest);args[i]=str(dest)\n'
                           '(folder/"arguments.json").write_text(json.dumps(args))\n'
                           f'os.execv({tools["lld"]!r},[{tools["lld"]!r},*args])\n')
        wrapper.chmod(0o755)
        run([tools['rustc'], '--target=wasm32-unknown-unknown', '--crate-type=cdylib', '-Copt-level=2',
             '-Clinker='+str(wrapper), source, '-o', folder/'original.wasm'])
        args = json.loads((folder/'arguments.json').read_text())
        index = args.index('-o')
        del args[index:index+2]
        if '-flavor' in args:
            index = args.index('-flavor');del args[index:index+2]
        add('core-rust-collections', [], 8128, flags=args, family='collections', language='Rust')
        for path in folder.iterdir():
            if path.is_file(): inputs[str(path)] = digest(path)
    manifest = {'schema': 'bald.wasm-benchmark-corpus',
                'scope': 'Core generated C/C++ and optional captured Rust std links; exact per-arm arguments, semantic runtime equivalence, warm inputs, fresh outputs. Output layout/size can differ across linkers. Population is unclassified for PGO until declared by the campaign owner.',
                'arms': arms, 'environment': {'LC_ALL': 'C'}, 'input_sha256': inputs, 'cases': cases}
    (d/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    (d/'preparation.json').write_text(json.dumps({'commands': commands, 'tools': tools, 'scale': a.scale,
        'versions': {name: subprocess.check_output([path, '--version'], env=env, text=True).splitlines()[0]
                     for name, path in tools.items()}}, indent=2)+'\n')
    print(f'{len(cases)} core fixtures prepared: {d / "manifest.json"}; use prepare-wasm-scorecard.py for the complete suite')


if __name__ == '__main__':
    main()
