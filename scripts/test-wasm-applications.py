#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Pinned application acceptance against SDK LLD, including partial links.

Downloads stay in --directory. No performance measurements or hosted CI runs.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import shutil
import tarfile
import urllib.request

from reference_lld import linker_version, reference_lld
from script_support import sha256_file as digest

SOURCES = {
    'zlib': ('1.3.2', 'https://zlib.net/zlib-1.3.2.tar.gz', 'bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16'),
    'lua': ('5.5.1', 'https://www.lua.org/ftp/lua-5.5.1.tar.gz', '1c4b4068d67061f2a2231ad2b5422e77acea1487ea9890f6320af614f4373dce'),
    'json': ('3.12.0', 'https://raw.githubusercontent.com/nlohmann/json/v3.12.0/single_include/nlohmann/json.hpp', 'aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63'),
}


LUA_TESTS = ('https://www.lua.org/tests/lua-5.5.1-tests.tar.gz',
             'da07b543872dc0bb2ff12aabd0c248578d78df3eb6b67efdc537a46d455c7f31')

MODES = ['native', 'debug', 'unoptimized', 'full', 'thin']


def run(command, env, log, cwd=None):
    command = list(map(str, command))
    result = subprocess.run(command, env=env, cwd=cwd, text=True, capture_output=True, timeout=300)
    log.write_text(json.dumps(command)+'\n'+result.stdout+result.stderr)
    if result.returncode:
        raise RuntimeError(f'command failed ({result.returncode}); see {log}\n{result.stderr[-4000:]}')
    return result.stdout.strip()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sdk', required=True, type=Path)
    p.add_argument('--linker', required=True, action='append', type=Path)
    p.add_argument('--directory', required=True, type=Path)
    p.add_argument('--node', type=Path, help='runtime override (Node 24 supports the memory64/table64 cases)')
    p.add_argument('--case', action='append', choices=SOURCES)
    p.add_argument('--mode', action='append', choices=MODES)
    p.add_argument('--width', action='append', type=int, choices=[32, 64])
    p.add_argument('--wasi-sysroot', type=Path, help='also test zlib with system LLVM 18 and WASI (this libc cannot build Lua)')
    p.add_argument('--wasi-resource-dir', type=Path)
    p.add_argument('--wasi-sdk', type=Path, help='use a newer WASI SDK, including the Lua port configuration')
    p.add_argument('--wasi-lto-backend', type=Path, help='matching LLVM reader/worker backend for WASI SDK LTO')
    p.add_argument('--lua-tests', action='store_true', help='run the upstream portable Lua suite (requires --wasi-only --wasi-sdk --case lua)')
    p.add_argument('--wasi-only', action='store_true', help='run only the WASI application configurations')
    p.add_argument('--wasmtime', type=Path)
    p.add_argument('--reference-wasm-ld', type=Path,
                   help='wasm-ld for the reference WASI links without --wasi-sdk '
                   '(default: the pinned toolchain\'s, scripts/reference_lld.py)')
    a = p.parse_args()
    if a.lua_tests and (not a.wasi_only or not a.wasi_sdk or a.case != ['lua']):
        p.error('--lua-tests requires --wasi-only --wasi-sdk --case lua')
    if a.wasi_sdk:
        a.wasi_sdk = a.wasi_sdk.resolve()
        a.wasi_sysroot = a.wasi_sdk/'share/wasi-sysroot'
    if a.wasi_only and a.width and 64 in a.width:
        p.error('WASI application runtime checks are wasm32 only; SDK 33 has no wasm64 WASI sysroot (use the freestanding resolution stress suite for memory64)')
    if a.wasi_only and not a.wasi_sysroot:
        p.error('--wasi-only requires --wasi-sdk or --wasi-sysroot')
    sdk, d = a.sdk.resolve(), a.directory.resolve()
    d.mkdir(parents=True, exist_ok=True)
    source_dir = d/'sources'; source_dir.mkdir(exist_ok=True)
    fixtures = Path(__file__).resolve().parent/'fixtures/wasm-compat'
    partial_driver = Path(__file__).resolve().with_name('wasm-partial-driver.py')
    linkers = {f'{i}-{path.name}': path.resolve() for i, path in enumerate(a.linker)}
    env = {**os.environ, 'EMCC_CORES': '2', 'BINARYEN_CORES': '2', 'RAYON_NUM_THREADS': '2', 'EMCC_SKIP_SANITY_CHECK': '1'}
    # Reference links must not inherit a user's alternative LLVM root.
    for key in ('EM_LLVM_ROOT', 'BALD_LTO_ADAPTER', 'BALD_REAL_LINKER'):
        env.pop(key, None)
    node = a.node.resolve() if a.node else next((sdk/'node').glob('*/bin/node'))
    sdk_version = run([sdk/'upstream/emscripten/emcc', '--version'], env, d/'sdk-version.log')
    report = {'status': 'running', 'sdk': sdk_version, 'linkers': {n: {'path': str(v), 'sha256': digest(v)} for n, v in linkers.items()}, 'sources': {}, 'runs': []}
    apps = a.case or list(SOURCES)
    modes = a.mode or MODES
    widths = a.width or [32, 64]
    wasi_apps = {'zlib', 'lua'} if a.wasi_sdk else {'zlib'}
    if a.wasi_only and any(app not in wasi_apps for app in apps):
        p.error('--wasi-only requires --case zlib and/or --case lua (Lua requires --wasi-sdk)')
    if a.wasi_sdk and any(mode in ('full', 'thin') for mode in modes) and not a.wasi_lto_backend:
        p.error('WASI SDK full/ThinLTO requires --wasi-lto-backend with a matching LLVM backend')
    cells = (0 if a.wasi_only else len(apps)*len(widths)) + (sum(app in wasi_apps for app in apps) if a.wasi_sysroot else 0)
    report['expected_runs'] = cells*len(modes)*(1+2*len(linkers))
    if a.wasi_lto_backend:
        backend = a.wasi_lto_backend.resolve()
        manifest = backend if backend.is_file() else backend/'backend.json'
        identity = json.loads(manifest.read_text())
        report['wasi_lto_backend'] = {'manifest': identity, 'path': str(manifest),
            'sha256': {key: digest(manifest.parent/identity[key]) for key in ('library', 'helper')}}
    reference_wasm_ld = str(a.reference_wasm_ld or reference_lld('wasm-ld'))
    if a.wasi_sysroot and not a.wasi_sdk:
        report['reference_wasm_ld'] = {'path': reference_wasm_ld, 'version': linker_version(reference_wasm_ld)}
    report['node'] = run([node, '--version'], env, d/'node-version.log')
    (d/'acceptance.json').write_text(json.dumps(report, indent=2)+'\n')
    wasi_js = d/'wasi.js'
    wasi_js.write_text("const fs=require('fs');const {WASI}=require('wasi');const w=new WASI({version:'preview1',args:[],env:{},preopens:{'.':process.cwd()},returnOnExit:true});const m=new WebAssembly.Module(fs.readFileSync(process.argv[2]));process.exitCode=w.start(new WebAssembly.Instance(m,{wasi_snapshot_preview1:w.wasiImport}));\n")
    if a.lua_tests:
        wasi_js.write_text(wasi_js.read_text().replace("preopens:{'.':process.cwd()}", "preopens:{'.':process.cwd(),'/dev':'/dev'}"))
    if a.wasi_sysroot:
        if (not a.wasi_resource_dir and not a.wasi_sdk) or not a.wasmtime:
            p.error('WASI checks require --wasi-resource-dir and --wasmtime')
        report['wasmtime'] = run([a.wasmtime.resolve(), '--version'], env, d/'wasmtime-version.log')
        wasi_compiler = a.wasi_sdk/'bin/clang' if a.wasi_sdk else Path('/usr/bin/clang-18')
        report['wasi_compiler'] = run([wasi_compiler, '--version'], env, d/'wasi-version.log')
    if a.lua_tests:
        tests_archive = source_dir/'lua-tests.tar.gz'
        if not tests_archive.exists(): urllib.request.urlretrieve(LUA_TESTS[0], tests_archive)
        if digest(tests_archive) != LUA_TESTS[1]: raise RuntimeError('Lua tests: source checksum mismatch')
        with tarfile.open(tests_archive) as archive: archive.extractall(source_dir, filter='data')
        report['lua_tests'] = {'url': LUA_TESTS[0], 'sha256': LUA_TESTS[1], 'controls': {'_port': True, '_soft': True, 'T': False}}
    for app in apps:
        version, url, sha = SOURCES[app]
        download = source_dir/(app+('.hpp' if app == 'json' else '.tar.gz'))
        if not download.exists(): urllib.request.urlretrieve(url, download)
        if digest(download) != sha: raise RuntimeError(f'{app}: source checksum mismatch')
        if app == 'json':
            root = source_dir
            sources = []
        else:
            with tarfile.open(download) as archive: archive.extractall(source_dir, filter='data')
            root = source_dir/f'{app}-{version}'
            if app == 'lua': root /= 'src'
            sources = sorted(x for x in root.glob('*.c') if x.name not in ('lua.c', 'luac.c', 'example.c', 'minigzip.c'))
        fixture = fixtures/(app+('.cpp' if app == 'json' else '.c'))
        report['sources'][app] = {'version': version, 'url': url, 'sha256': sha, 'fixture_sha256': digest(fixture)}
        environments = ([] if a.wasi_only else ['emscripten']) + (['wasi'] if a.wasi_sysroot and app in wasi_apps else [])
        for environment in environments:
            for width in ([32] if environment == 'wasi' else widths):
                for mode in modes:
                    case = f'{environment}-{app}-{width}-{mode}' + ('-upstream' if a.lua_tests else '')
                    work = d/case; work.mkdir(exist_ok=True)
                    flags = ['-O0' if mode == 'unoptimized' else '-O2', '-I'+str(root)]
                    if app == 'zlib': flags += ['-DZ_HAVE_UNISTD_H']
                    if mode in ('debug', 'unoptimized'): flags += ['-g']
                    if mode in ('full', 'thin'): flags += ['-flto='+mode]
                    if environment == 'emscripten':
                        compiler = sdk/('upstream/emscripten/em++' if app == 'json' else 'upstream/emscripten/emcc')
                        ar = sdk/'upstream/bin/llvm-ar'
                        if width == 64: flags += ['-sMEMORY64=1']
                        if app == 'json': flags += ['-std=c++17', '-fwasm-exceptions']
                    else:
                        compiler = wasi_compiler
                        ar = a.wasi_sdk/'bin/llvm-ar' if a.wasi_sdk else Path('/usr/bin/llvm-ar-18')
                        flags += ['--target=wasm32-wasip1' if a.wasi_sdk else '--target=wasm32-wasi', '--sysroot='+str(a.wasi_sysroot.resolve())]
                        if not a.wasi_sdk:
                            flags += ['-resource-dir='+str(a.wasi_resource_dir.resolve()), '-isystem', '/usr/lib/llvm-18/lib/clang/18/include']
                        if app == 'lua':
                            flags += ['-D_POSIX_C_SOURCE=200809L', '-D_WASI_EMULATED_SIGNAL', '-D_WASI_EMULATED_PROCESS_CLOCKS', '-include', str(fixtures/'lua-wasi-config.h'), '-mllvm', '-wasm-enable-sjlj', '-mllvm', '-wasm-use-legacy-eh=false']
                    selected_fixture = fixtures/'lua-wasi.c' if environment == 'wasi' and app == 'lua' else fixture
                    if a.lua_tests: selected_fixture = fixtures/'lua-upstream.c'
                    fixture_files = [fixture, selected_fixture, fixtures/'lua-wasi-config.h'] if selected_fixture != fixture else [fixture]
                    fixture_hashes = {x.name: digest(x) for x in fixture_files}
                    inputs = [*sources, selected_fixture]
                    identity = {'flags': flags, 'compiler': str(compiler), 'version': sdk_version if environment == 'emscripten' else report['wasi_compiler'], 'source': sha, 'fixtures': fixture_hashes}
                    stamp = work/'build.json'
                    objects = [work/(str(i)+'.o') for i in range(len(inputs))]
                    if not stamp.exists() or json.loads(stamp.read_text()) != identity or not all(x.exists() for x in objects):
                        def compile_one(pair):
                            i, source = pair
                            run([compiler, *flags, '-c', source, '-o', objects[i]], env, work/f'compile-{i}.log')
                        with ThreadPoolExecutor(max_workers=2) as pool:
                            list(pool.map(compile_one, enumerate(inputs)))
                        stamp.write_text(json.dumps(identity, indent=2)+'\n')
                    archive = work/'application.a'
                    archive.unlink(missing_ok=True)
                    if sources: run([ar, 'rcs', archive, *objects[:-1]], env, work/'archive.log')
                    link_inputs = [objects[-1], *([archive] if sources else [])]
                    variants = [('lld', None, False)] + [(name, linker, partial) for name, linker in linkers.items() for partial in (False, True)]
                    for name, linker, partial in variants:
                        label = name+('-partial' if partial else '-direct')
                        output = work/(label+('.js' if environment == 'emscripten' else '.wasm'))
                        link_env = dict(env)
                        link_flags = ['-Wl,--threads=2']
                        if mode in ('full', 'thin'): link_flags += ['-Wl,--thinlto-jobs=2']
                        if environment == 'emscripten':
                            link_flags += ['-sENVIRONMENT=node', '-sEXIT_RUNTIME=1', '-sSTACK_SIZE=1048576']
                            # The pinned SDK's LLD puts data first and cannot
                            # parse --no-stack-first. Current Bald follows
                            # LLD 23's stack-first default; explicitly retain
                            # the SDK's layout for candidate links/captures.
                            if linker: link_flags += ['-Wl,--no-stack-first']
                            if linker:
                                tools = work/label; tools.mkdir(exist_ok=True)
                                for tool in (sdk/'upstream/bin').iterdir():
                                    dest = tools/tool.name
                                    dest.unlink(missing_ok=True)
                                    dest.symlink_to((partial_driver if partial else linker) if tool.name == 'wasm-ld' else tool)
                                link_env['EM_LLVM_ROOT'] = str(tools)
                        else:
                            selected = partial_driver if partial else linker
                            reference = a.wasi_sdk/'bin/wasm-ld' if a.wasi_sdk else reference_wasm_ld
                            link_flags += ['-fuse-ld='+str(selected or reference), '-Wl,-z,stack-size=1048576']
                            if linker and not a.wasi_sdk: link_flags += ['-Wl,--lto-library=/usr/lib/llvm-18/lib/libLTO.so']
                            if app == 'lua':
                                link_flags += ['-lsetjmp', '-lwasi-emulated-signal', '-lwasi-emulated-process-clocks']
                                if mode in ('full', 'thin'):
                                    # SDK 33 LTO also needs the exception model explicitly selected;
                                    # SJLJ alone produces uncaught coroutine exceptions at runtime.
                                    link_flags += ['-Wl,-mllvm,-wasm-enable-sjlj,-mllvm,-wasm-use-legacy-eh=false,-mllvm,-exception-model=wasm']
                            if linker and a.wasi_sdk and mode in ('full', 'thin'):
                                link_flags += ['-Wl,--lto-backend='+str(a.wasi_lto_backend.resolve()), '-Wl,--verbose']
                        if partial: link_env['BALD_REAL_LINKER'] = str(linker)
                        command = [compiler, *flags, *link_inputs, *link_flags, '-o', output]
                        link_log = work/(label+'-link.log')
                        run(command, link_env, link_log)
                        if linker and environment == 'wasi' and a.wasi_sdk and mode in ('full', 'thin'):
                            assert 'bald-wasm: using LTO backend' in link_log.read_text(), 'requested LTO backend was not used'
                        runtime_work = work
                        if a.lua_tests:
                            runtime_work = work/(label+'-tests')
                            if runtime_work.exists(): shutil.rmtree(runtime_work)
                            shutil.copytree(source_dir/'lua-5.5.1-tests', runtime_work)
                        runtime = [node, output] if environment == 'emscripten' else [node, wasi_js, output]
                        result = run(runtime, env, work/(label+'-runtime.log'), cwd=runtime_work)
                        if a.lua_tests:
                            assert 'final OK !!!' in result and result.endswith('lua-upstream=ok'), result[-2000:]
                            result = 'lua-upstream=ok'
                        if result != ('lua-upstream=ok' if a.lua_tests else app+'=ok'): raise RuntimeError((case, label, result))
                        engines = ['Node']
                        if environment == 'wasi':
                            result = run([a.wasmtime.resolve(), 'run', '-W', 'exceptions=y', '--dir=.', *(['--dir=/dev'] if a.lua_tests else []), output], env, work/(label+'-wasmtime.log'), cwd=runtime_work)
                            if a.lua_tests:
                                assert 'final OK !!!' in result and result.endswith('lua-upstream=ok'), result[-2000:]
                                result = 'lua-upstream=ok'
                            if result != ('lua-upstream=ok' if a.lua_tests else app+'=ok'): raise RuntimeError((case, label, result))
                            engines.append('Wasmtime')
                        wasm = output.with_suffix('.wasm')
                        report['runs'].append({'case': case, 'linker': name, 'partial': partial, 'result': result, 'engines': engines, 'compile_flags': flags, 'fixture_sha256': fixture_hashes, 'wasm_sha256': digest(wasm), 'wasm_bytes': wasm.stat().st_size})
                        (d/'acceptance.json').write_text(json.dumps(report, indent=2)+'\n')
                        print('PASS:', case, label, ','.join(engines), flush=True)
    assert len(report['runs']) == report['expected_runs'], 'incomplete application matrix'
    report['status'] = 'passed'
    (d/'acceptance.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f"PASS: {len(report['runs'])} application variants", flush=True)


if __name__ == '__main__': main()
