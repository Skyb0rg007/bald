#!/usr/bin/env python3
"""Load bald side modules using Emscripten's real dlopen/dlsym runtime.

The main executable and its dynamic loader use the SDK linker. Only side-module
links use bald; dynamic main executables are a separate parity milestone.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--sdk',required=True,type=Path)
p.add_argument('--linker',required=True,type=Path)
p.add_argument('--partial',action='store_true')
a=p.parse_args()
sdk,linker=a.sdk.resolve(),a.linker.resolve()
env=dict(os.environ,EMCC_CORES='2',RAYON_NUM_THREADS='2',EMCC_SKIP_SANITY_CHECK='1')
if a.partial:
    env['BALD_REAL_LINKER']=str(linker)
    linker=Path(__file__).with_name('wasm-partial-driver.py').resolve()
with tempfile.TemporaryDirectory(prefix='bald-dylink-') as tmp:
    d=Path(tmp);tools=d/'llvm';tools.mkdir()
    for tool in (sdk/'upstream/bin').iterdir():
        (tools/tool.name).symlink_to(linker if tool.name=='wasm-ld' else tool)
    (d/'side.c').write_text('''
extern int external;
extern int callback(int);
__attribute__((weak)) extern int absent;
__attribute__((weak)) extern int absent_function(void);
int value=20; int *p=&value; int (*f)(int)=callback;
__attribute__((constructor)) static void init(void){value++;}
int result(void){if(&absent || absent_function)return -1;return *p+external+f(11);}
''')
    (d/'main.c').write_text('''
#include <dlfcn.h>
#include <stdio.h>
#include <emscripten.h>
EMSCRIPTEN_KEEPALIVE int external=10;
EMSCRIPTEN_KEEPALIVE int callback(int x){return x;}
int main(int argc,char **argv){
    void *h=dlopen(argv[1],RTLD_NOW);
    if(!h){puts(dlerror());return 1;}
    int(*f)(void)=dlsym(h,"result"); if(!f)return 2;
    int n=f(); if(n!=42)return 3;
    printf("answer=%d\\n",n); dlclose(h); return 0;
}
''')
    emcc=str(sdk/'upstream/emscripten/emcc')
    for wide in [False,True]:
        flags=['-sMEMORY64=1'] if wide else []
        subprocess.run([emcc,str(d/'side.c'),'-sSIDE_MODULE=1','-O1',*flags,'-o',str(d/'side.wasm')],
            env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
        # Use the original SDK tool directory for the main module.
        subprocess.run([emcc,str(d/'main.c'),'-sMAIN_MODULE=2','-sENVIRONMENT=node',*flags,'-o',str(d/'main.js')],
            env=dict(env,EM_LLVM_ROOT=str(sdk/'upstream/bin')),check=True)
        node=os.environ.get('NODE') or (str(next((sdk/'node').glob('*/bin/node'))) if wide else 'node')
        result=subprocess.run([node,str(d/'main.js'),'side.wasm'],check=True,text=True,capture_output=True,timeout=60)
        assert result.stdout.strip()=='answer=42',result.stdout
        print('PASS: Emscripten dlopen/dlsym '+('memory64/table64' if wide else 'wasm32'),flush=True)
        # The pinned loader loses its weak-import set during recursive loading
        # (also with SDK-linked modules). Keep weak imports in the direct case.
        (d/'dependent.c').write_text((d/'side.c').read_text().replace('if(&absent || absent_function)return -1;', ''))
        # Dependency is loaded from dylink.0, not explicitly named by the host.
        (d/'leaf.c').write_text('int external=9; __attribute__((constructor)) static void init(void){external++;} int callback(int x){return x;}')
        main = (d/'main.c').read_text().replace('EMSCRIPTEN_KEEPALIVE int external=10;', '').replace('EMSCRIPTEN_KEEPALIVE int callback(int x){return x;}', '')
        (d/'dependency-main.c').write_text(main)
        subprocess.run([emcc,str(d/'dependency-main.c'),'-sMAIN_MODULE=2','-sENVIRONMENT=node',*flags,'-o',str(d/'dependency-main.js')],
            env=dict(env,EM_LLVM_ROOT=str(sdk/'upstream/bin')),check=True)
        for producer, root in [('sdk',sdk/'upstream/bin'),('bald',tools)]:
            subprocess.run([emcc,str(d/'leaf.c'),'-sSIDE_MODULE=1','-O1',*flags,'-o',str(d/'libleaf.so')],
                env=dict(env,EM_LLVM_ROOT=str(root)),check=True)
            subprocess.run([emcc,str(d/'dependent.c'),str(d/'libleaf.so'),'-sSIDE_MODULE=1','-O1',*flags,'-o',str(d/'dependent.wasm')],
                env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
            result=subprocess.run([node,str(d/'dependency-main.js'),'dependent.wasm'],text=True,capture_output=True,timeout=60)
            assert result.returncode == 0,(result.stdout,result.stderr)
            assert result.stdout.strip()=='answer=42',result.stdout
            print('PASS: Emscripten dependency '+producer+' '+('memory64/table64' if wide else 'wasm32'),flush=True)
