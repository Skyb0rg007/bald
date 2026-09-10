#!/usr/bin/env python3
"""Exercise module-local TLS through Emscripten dlopen and real pthreads."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--sdk',required=True,type=Path)
p.add_argument('--linker',required=True,type=Path)
p.add_argument('--partial',action='store_true')
p.add_argument('--main-linker',action='store_true')
p.add_argument('--symbolic',action='store_true')
p.add_argument('--dependency',action='store_true')
a=p.parse_args()
sdk,linker=a.sdk.resolve(),a.linker.resolve()
env=dict(os.environ,EMCC_CORES='2',RAYON_NUM_THREADS='2',EMCC_SKIP_SANITY_CHECK='1')
if a.partial:
    env['BALD_REAL_LINKER']=str(linker)
    linker=Path(__file__).with_name('wasm-partial-driver.py').resolve()
with tempfile.TemporaryDirectory(prefix='bald-dylink-tls-') as tmp:
    d=Path(tmp);tools=d/'llvm';tools.mkdir()
    for tool in (sdk/'upstream/bin').iterdir():
        (tools/tool.name).symlink_to(linker if tool.name=='wasm-ld' else tool)
    (d/'side.c').write_text('''
_Thread_local volatile int value=42;
_Thread_local volatile int zero __attribute__((aligned(64)));
int get(void){return value+zero;}
void set(int n){value=n;zero=1;}
''')
    if a.dependency:
        (d/'leaf.c').write_text('_Thread_local volatile int value=42; _Thread_local volatile int zero __attribute__((aligned(64)));')
        (d/'side.c').write_text((d/'side.c').read_text().replace('_Thread_local volatile int value=42;', 'extern _Thread_local volatile int value;').replace('_Thread_local volatile int zero __attribute__((aligned(64)));', 'extern _Thread_local volatile int zero;'))
    (d/'main.c').write_text('''
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
static int (*get)(void);
static void (*set)(int);
static void *worker(void *arg){
    if(get()!=42)return (void *)1;
    set((int)(intptr_t)arg);
    return (void *)(intptr_t)(get()!=(int)(intptr_t)arg+1);
}
int main(void){
    void *h=dlopen("side.wasm",RTLD_NOW);
    if(!h){puts(dlerror());return 1;}
    get=dlsym(h,"get");set=dlsym(h,"set");
    if(!get||!set||get()!=42)return 2;
    set(9);
    pthread_t a,b;void *ar,*br;
    if(pthread_create(&a,0,worker,(void *)19)||pthread_create(&b,0,worker,(void *)29))return 3;
    if(pthread_join(a,&ar)||pthread_join(b,&br)||ar||br||get()!=10)return 4;
    puts("tls=42 isolated=10,20,30");return 0;
}
''')
    emcc=str(sdk/'upstream/emscripten/emcc')
    for wide in [False,True]:
        flags=['-pthread','-O1',*(['-sMEMORY64=1'] if wide else [])]
        dependencies=[]
        if a.dependency:
            dependencies=[str(d/'leaf.so')]
            subprocess.run([emcc,str(d/'leaf.c'),'-sSIDE_MODULE=1',*flags,'-o',*dependencies],
                env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
        subprocess.run([emcc,str(d/'side.c'),*dependencies,'-sSIDE_MODULE=1',*flags,*(['-Wl,-Bsymbolic'] if a.symbolic else []),'-o',str(d/'side.wasm')],
            env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
        subprocess.run([emcc,str(d/'main.c'),'-sMAIN_MODULE=1','-sENVIRONMENT=node',
            '-sPTHREAD_POOL_SIZE=2',*flags,'-o',str(d/'main.js')],
            env=dict(env,EM_LLVM_ROOT=str(tools if a.main_linker else sdk/'upstream/bin')),check=True)
        node=os.environ.get('NODE') or str(next((sdk/'node').glob('*/bin/node')))
        result=subprocess.run([node,str(d/'main.js')],cwd=d,text=True,capture_output=True,timeout=60)
        assert result.returncode==0,(result.returncode,result.stdout,result.stderr)
        assert result.stdout.strip()=='tls=42 isolated=10,20,30',result.stdout
        print('PASS: Emscripten dlopen pthread TLS '+('memory64/table64' if wide else 'wasm32')+(' dependency' if a.dependency else ' symbolic' if a.symbolic else ''),flush=True)
