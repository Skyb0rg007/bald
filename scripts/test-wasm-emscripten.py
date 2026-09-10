#!/usr/bin/env python3
"""Run real Emscripten C, C++ and exception programs through bald.

Uses a temporary LLVM tool directory containing symlinks, overriding only
wasm-ld. The supplied SDK and its original linker are never modified.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--sdk', required=True, type=Path, help='activated emsdk directory (tested: 4.0.14)')
p.add_argument('--linker', required=True, type=Path)
p.add_argument('--partial', action='store_true', help='insert a relocatable link before the final link')
a = p.parse_args()
sdk, linker = a.sdk.resolve(), a.linker.resolve()
if a.partial:
    os.environ['BALD_REAL_LINKER'] = str(linker)
    linker = Path(__file__).with_name('wasm-partial-driver.py').resolve()
with tempfile.TemporaryDirectory(prefix='bald-wasm-emcc-') as tmp:
    d = Path(tmp)
    tools = d/'llvm'
    tools.mkdir()
    for tool in (sdk/'upstream/bin').iterdir():
        (tools/tool.name).symlink_to(linker if tool.name == 'wasm-ld' else tool)
    env = dict(os.environ, EM_LLVM_ROOT=str(tools), EMCC_CORES='2', RAYON_NUM_THREADS='2', EMCC_SKIP_SANITY_CHECK='1')
    cases = [
        ('c', 'c', '#include <stdio.h>\n#include <stdlib.h>\nint main(){int *p=malloc(16);p[0]=42;printf("answer=%d\\n",p[0]);free(p);}', []),
        ('em_js', 'c', '#include <emscripten.h>\n#include <stdio.h>\nEM_JS(int, twice, (int n), { return n*2; });\nint main(){printf("answer=%d\\n",twice(21));}', []),
        ('cpp', 'cpp', '#include <iostream>\n#include <vector>\n#include <numeric>\nint main(){std::vector<int> v{1,2,3,4,5,6};std::cout<<"answer="<<std::accumulate(v.begin(),v.end(),0)*2<<"\\n";}', []),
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
        if name in ('cpp', 'exceptions', 'pthread_tls'))
    for name, extension, source, flags in cases:
        src, out = d/(name+'.'+extension), d/(name+'.js')
        src.write_text(source)
        command = [str(sdk/'upstream/emscripten'/('emcc' if extension == 'c' else 'em++')), str(src), '-sENVIRONMENT=node', *flags, '-o', str(out)]
        subprocess.run(command, env=env, check=True)
        memory64 = '-sMEMORY64=1' in flags
        node = os.environ.get('NODE') or (str(next((sdk/'node').glob('*/bin/node'), Path('node'))) if memory64 else 'node')
        v8_options = subprocess.run([node, '--v8-options'], capture_output=True, text=True, check=True).stdout if memory64 else ''
        node_flags = ['--experimental-wasm-memory64'] if '--experimental-wasm-memory64' in v8_options else []
        result = subprocess.run([node, *node_flags, str(out)], text=True, capture_output=True, check=True, timeout=60)
        assert result.stdout.strip() == 'answer=42', result.stdout
        print(f'PASS: Emscripten {name}')
