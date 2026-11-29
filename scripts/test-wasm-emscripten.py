#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run real Emscripten C, C++ and exception programs through bald.

Uses a temporary LLVM tool directory containing symlinks, overriding only
wasm-ld. The supplied SDK and its original linker are never modified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import platform
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--sdk', required=True, type=Path, help='activated emsdk directory (tested: 4.0.14)')
p.add_argument('--linker', required=True, type=Path)
p.add_argument('--partial', action='store_true', help='insert a relocatable link before the final link')
p.add_argument('--lto', choices=['full', 'thin'], help='optimize application and SDK libraries with LTO')
p.add_argument('--instructions', type=Path, help='compare SDK link instructions and elapsed time with LLD and write JSON')
p.add_argument('--samples', type=int, default=3)
p.add_argument('--linker-threads', type=int, help='set the same general thread limit for both linkers')
p.add_argument('--case', action='append', help='run only named runtime cases (repeatable)')
a = p.parse_args()
if a.samples < 1:
    p.error('--samples must be positive')
if a.linker_threads is not None and a.linker_threads < 1:
    p.error('--linker-threads must be positive')
if a.instructions and a.partial:
    p.error('--instructions does not support --partial')
sdk, linker = a.sdk.resolve(), a.linker.resolve()
if a.partial:
    os.environ['BALD_REAL_LINKER'] = str(linker)
    linker = Path(__file__).with_name('wasm-partial-driver.py').resolve()
with tempfile.TemporaryDirectory(prefix='bald-wasm-emcc-') as tmp:
    d = Path(tmp)
    tools = d/'llvm'
    tools.mkdir()
    if a.instructions:
        measured_linker = linker
        linker = d/'measure-linker'
        driver = Path(__file__).with_name('wasm-emscripten-measure.py').resolve()
        linker.write_text('#!/bin/sh\nexec '+shlex.join([
            str(driver), '--bald', str(measured_linker),
            '--lld', str(sdk/'upstream/bin/wasm-ld'),
            '--report', str(a.instructions.resolve()), '--samples', str(a.samples),
            '--'])+' "$@"\n')
        linker.chmod(0o755)
        a.instructions.parent.mkdir(parents=True, exist_ok=True)
        package = measured_linker.parent.parent/'package.json'
        a.instructions.write_text(json.dumps({'sdk_clang': subprocess.check_output([
            str(sdk/'upstream/bin/clang'), '--version'], text=True).strip(),
            'package_manifest_sha256': hashlib.sha256(package.read_bytes()).hexdigest() if package.is_file() else None,
            'package_llvm_version': json.loads(package.read_text())['llvm_version'] if package.is_file() else None,
            'kernel': platform.release(),
            'cpu_affinity': sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None,
            'samples': a.samples, 'threads': a.linker_threads,
            'cpu': next((line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), 'unknown'),
            'lto': a.lto, 'metric': 'retired user-mode instructions and separately measured elapsed seconds',
            'scope': 'linker and descendants; identical inputs; fresh outputs; warm input cache; excludes compiler and Binaryen',
            'runs': []}, indent=2)+'\n')
    for tool in (sdk/'upstream/bin').iterdir():
        (tools/tool.name).symlink_to(linker if tool.name == 'wasm-ld' else tool)
    env = dict(os.environ, EM_LLVM_ROOT=str(tools), EMCC_CORES='2', BINARYEN_CORES='2', BALD_THREADS='2', EMCC_SKIP_SANITY_CHECK='1')
    # Emscripten 4.0.14 assumes an older linker defaults to stack-last at -O2.
    # Select the layout explicitly for both Bald and the reference linker.
    lto_flags = ['-O2', '-Wl,--stack-first', '-flto='+a.lto, '-Wl,--thinlto-jobs=2'] if a.lto else []
    cases = [
        ('c', 'c', '#include <stdio.h>\n#include <stdlib.h>\nint main(){int *p=malloc(16);p[0]=42;printf("answer=%d\\n",p[0]);free(p);}', []),
        ('em_js', 'c', '#include <emscripten.h>\n#include <stdio.h>\nEM_JS(int, twice, (int n), { return n*2; });\nint main(){printf("answer=%d\\n",twice(21));}', []),
        ('cpp', 'cpp', '#include <iostream>\n#include <vector>\n#include <numeric>\nint main(){std::vector<int> v{1,2,3,4,5,6};std::cout<<"answer="<<std::accumulate(v.begin(),v.end(),0)*2<<"\\n";}', []),
        ('archive', 'c', '#include <stdio.h>\nextern int library_answer(void);\nint main(){printf("answer=%d\\n",library_answer());}', []),
        ('exceptions', 'cpp', '#include <iostream>\n#include <stdexcept>\nint main(){try{throw std::runtime_error("answer=42");}catch(const std::exception& e){std::cout<<e.what()<<"\\n";}}', ['-fwasm-exceptions']),
        ('memory64_c', 'c', '#include <stdio.h>\n#include <stdlib.h>\nint main(){long *p=malloc(16);p[0]=42;printf("answer=%ld\\n",p[0]);free(p);}', ['-sMEMORY64=1']),
        ('pthread_tls', 'c', r"""
#include <pthread.h>
#include <stdio.h>
static _Thread_local int value = 17;
static _Thread_local int zero;
static void *worker(void *arg) {
    if (value != 17 || zero != 0) return (void *)1;
    value = 42; zero = 9;
    return (void *)(long)value;
}
int main(void) {
    value = 41; zero = 3;
    pthread_t thread; void *result;
    if (pthread_create(&thread, 0, worker, 0) || pthread_join(thread, &result)) return 1;
    if (value != 41 || zero != 3 || (long)result != 42) return 2;
    puts("answer=42");
}
""", ['-pthread', '-sPTHREAD_POOL_SIZE=2', '-sEXIT_RUNTIME=1']),
    ]
    cases.extend((name+'_memory64', extension, source, [*flags, '-sMEMORY64=1'])
        for name, extension, source, flags in list(cases)
        if name in ('cpp', 'exceptions', 'pthread_tls', 'archive'))
    if a.case:
        unknown = set(a.case) - {case[0] for case in cases}
        if unknown:
            p.error('unknown runtime cases: '+', '.join(sorted(unknown)))
        cases = [case for case in cases if case[0] in a.case]
    for name, extension, source, flags in cases:
        src, out = d/(name+'.'+extension), d/(name+'.js')
        src.write_text(source)
        if name.startswith('archive'):
            provider = d/(name+'-provider.c')
            provider.write_text('extern int library_value(void); int library_answer(void){return library_value()*2;}')
            value = d/(name+'-value.c')
            value.write_text('int library_value(void){return 21;}')
            unused = d/(name+'-unused.c')
            unused.write_text('extern void missing(void); __attribute__((constructor)) static void unused_ctor(void){missing();}')
            objects = []
            for unit in [provider, value, unused]:
                obj = unit.with_suffix('.o')
                subprocess.run([str(sdk/'upstream/emscripten/emcc'),
                                *(f for f in lto_flags if not f.startswith('-Wl,')), *flags,
                                '-c', str(unit), '-o', str(obj)], env=env, check=True)
                objects.append(str(obj))
            archive = d/(name+'.a')
            subprocess.run([str(sdk/'upstream/emscripten/emar'), 'rcs', str(archive), *objects], env=env, check=True)
            flags = [*flags, str(archive)]
        command = [str(sdk/'upstream/emscripten'/('emcc' if extension == 'c' else 'em++')), str(src), '-sENVIRONMENT=node', *lto_flags, *flags, '-o', str(out)]
        if a.linker_threads is not None:
            command.append('-Wl,--threads='+str(a.linker_threads))
        subprocess.run(command, env={**env, 'BALD_EMCC_CASE': name}, check=True)
        memory64 = '-sMEMORY64=1' in flags
        node = os.environ.get('NODE') or (str(next((sdk/'node').glob('*/bin/node'), Path('node'))) if memory64 else 'node')
        v8_options = subprocess.run([node, '--v8-options'], capture_output=True, text=True, check=True).stdout if memory64 else ''
        node_flags = ['--experimental-wasm-memory64'] if '--experimental-wasm-memory64' in v8_options else []
        result = subprocess.run([node, *node_flags, str(out)], text=True, capture_output=True, check=True, timeout=60)
        assert result.stdout.strip() == 'answer=42', result.stdout
        print(f'PASS: Emscripten {name}', flush=True)
        if a.instructions:
            # Run the reference through the same JS/Binaryen postprocessing,
            # rather than assuming that a successful reference link is correct.
            subprocess.run(command, env={**env, 'BALD_EMCC_USE_REFERENCE': '1'}, check=True)
            reference = subprocess.run([node, *node_flags, str(out)], text=True, capture_output=True, check=True, timeout=60)
            assert reference.stdout == result.stdout, (reference.stdout, result.stdout)
            report = json.loads(a.instructions.read_text())
            for record in report['runs']:
                if record['case'] == name:
                    record['runtime_verified'] = ['bald', 'lld']
            a.instructions.write_text(json.dumps(report, indent=2)+'\n')
            print(f'PASS: Emscripten LLD reference {name}', flush=True)
    # Signature recovery happens in the final link. Mixed-signature partial
    # objects remain a separate object-format parity case.
    if not a.partial and not a.lto and not a.instructions and not a.case:
        provider=d/'signature-provider.c'
        provider.write_text('__attribute__((noinline)) int mismatched(int x){return x+1;} int good(void){return mismatched(41);}')
        caller=d/'signature-caller.c'
        caller.write_text('#include <stdio.h>\nextern int mismatched(void); extern int good(void); int main(int argc,char **argv){if(argc>1)return mismatched();printf("answer=%d\\n",good());return 0;}')
        for wide in [False,True]:
            flags=['-sMEMORY64=1'] if wide else []
            out=d/'signature.js'
            linked=subprocess.run([str(sdk/'upstream/emscripten/emcc'),str(provider),str(caller),'-sENVIRONMENT=node',*flags,'-o',str(out)],env=env,text=True,capture_output=True,check=True)
            assert 'function signature mismatch' in linked.stderr,linked.stderr
            node=os.environ.get('NODE') or (str(next((sdk/'node').glob('*/bin/node'))) if wide else 'node')
            good=subprocess.run([node,str(out)],text=True,capture_output=True,check=True,timeout=60)
            assert good.stdout.strip()=='answer=42',good.stdout
            trapped=subprocess.run([node,str(out),'bad'],text=True,capture_output=True,timeout=60)
            assert trapped.returncode!=0 and 'unreachable' in trapped.stderr,(trapped.stdout,trapped.stderr)
            print('PASS: Emscripten signature recovery '+('memory64' if wide else 'wasm32'),flush=True)
