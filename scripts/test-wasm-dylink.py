#!/usr/bin/env python3
"""Load bald side modules using Emscripten's real dlopen/dlsym runtime.

By default the SDK links the main executable. With --main-linker, bald also
links the PIE main executable and its dynamic loader.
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
p.add_argument('--main-linker',action='store_true')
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
        # Exercise both SDK-hosted libraries and bald PIE hosts.
        subprocess.run([emcc,str(d/'main.c'),'-sMAIN_MODULE=2','-sENVIRONMENT=node',*flags,'-o',str(d/'main.js')],
            env=dict(env,EM_LLVM_ROOT=str(tools if a.main_linker else sdk/'upstream/bin')),check=True)
        node=os.environ.get('NODE') or (str(next((sdk/'node').glob('*/bin/node'))) if wide else 'node')
        result=subprocess.run([node,str(d/'main.js'),'side.wasm'],check=True,text=True,capture_output=True,timeout=60)
        assert result.stdout.strip()=='answer=42',result.stdout
        print('PASS: Emscripten dlopen/dlsym '+('memory64/table64' if wide else 'wasm32'),flush=True)
        (d/'symbolic.c').write_text('''
int value=20; int *p=&value;
int callback(int x){return x+1;} int (*f)(int)=callback;
extern int external;
int result(void){return *p+f(11)+external;}
''')
        host=(d/'main.c').read_text().replace('#include <stdio.h>', '#include <stdio.h>\n#include <stdlib.h>')
        host=host.replace('EMSCRIPTEN_KEEPALIVE int external=10;', 'EMSCRIPTEN_KEEPALIVE int external=10; EMSCRIPTEN_KEEPALIVE int value=100;')
        host=host.replace('if(n!=42)', 'if(n!=atoi(argv[2]))')
        (d/'symbolic-main.c').write_text(host)
        subprocess.run([emcc,str(d/'symbolic-main.c'),'-sMAIN_MODULE=2','-sENVIRONMENT=node',*flags,'-o',str(d/'symbolic-main.js')],
            env=dict(env,EM_LLVM_ROOT=str(tools if a.main_linker else sdk/'upstream/bin')),check=True)
        for binding, expected in [([],121),(['-Wl,-Bsymbolic'],42)]:
            subprocess.run([emcc,str(d/'symbolic.c'),'-sSIDE_MODULE=1','-O1',*flags,*binding,'-o',str(d/'symbolic.wasm')],
                env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
            result=subprocess.run([node,str(d/'symbolic-main.js'),'symbolic.wasm',str(expected)],text=True,capture_output=True,timeout=60)
            assert result.returncode==0,(result.stdout,result.stderr)
            assert result.stdout.strip()==f'answer={expected}',result.stdout
        print('PASS: Emscripten symbolic binding '+('memory64/table64' if wide else 'wasm32'),flush=True)
        # The pinned loader loses its weak-import set during recursive loading
        # (also with SDK-linked modules). Keep weak imports in the direct case.
        (d/'dependent.c').write_text((d/'side.c').read_text().replace('if(&absent || absent_function)return -1;', ''))
        # Dependency is loaded from dylink.0, not explicitly named by the host.
        (d/'leaf.c').write_text('int external=9; __attribute__((constructor)) static void init(void){external++;} int callback(int x){return x;}')
        main = (d/'main.c').read_text().replace('EMSCRIPTEN_KEEPALIVE int external=10;', '').replace('EMSCRIPTEN_KEEPALIVE int callback(int x){return x;}', '')
        (d/'dependency-main.c').write_text(main)
        subprocess.run([emcc,str(d/'dependency-main.c'),'-sMAIN_MODULE=2','-sENVIRONMENT=node',*flags,'-o',str(d/'dependency-main.js')],
            env=dict(env,EM_LLVM_ROOT=str(tools if a.main_linker else sdk/'upstream/bin')),check=True)
        for producer, root in [('sdk',sdk/'upstream/bin'),('bald',tools)]:
            subprocess.run([emcc,str(d/'leaf.c'),'-sSIDE_MODULE=1','-O1',*flags,'-o',str(d/'libleaf.so')],
                env=dict(env,EM_LLVM_ROOT=str(root)),check=True)
            subprocess.run([emcc,str(d/'dependent.c'),str(d/'libleaf.so'),'-sSIDE_MODULE=1','-O1',*flags,'-o',str(d/'dependent.wasm')],
                env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
            result=subprocess.run([node,str(d/'dependency-main.js'),'dependent.wasm'],text=True,capture_output=True,timeout=60)
            assert result.returncode == 0,(result.stdout,result.stderr)
            assert result.stdout.strip()=='answer=42',result.stdout
            print('PASS: Emscripten dependency '+producer+' '+('memory64/table64' if wide else 'wasm32'),flush=True)

        if a.main_linker:
            (d/'startup.c').write_text('''
#include <stdio.h>
#include <stdlib.h>
extern int result(void);
static int initialized;
__attribute__((constructor)) static void init(void){initialized=1;}
int main(void){
    int *p=malloc(sizeof(int)); if(!p)return 1;
    *p=result(); if(*p!=42 || !initialized)return 2;
    printf("answer=%d\\n",*p);free(p);return 0;
}
''')
            subprocess.run([emcc,str(d/'startup.c'),str(d/'dependent.wasm'),'-L'+str(d),'-sMAIN_MODULE=2','-sENVIRONMENT=node',*flags,'-o',str(d/'startup.js')],
                env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
            result=subprocess.run([node,str(d/'startup.js')],text=True,capture_output=True,timeout=60)
            assert result.returncode==0,(result.stdout,result.stderr)
            assert result.stdout.strip()=='answer=42',result.stdout
            print('PASS: Emscripten PIE startup dependency '+('memory64/table64' if wide else 'wasm32'),flush=True)

        # Locate a dependency only through the parent's runtime path. Both
        # modules live in the virtual filesystem; no default-path copy exists.
        subprocess.run([emcc,str(d/'dependent.c'),str(d/'libleaf.so'),'-sSIDE_MODULE=1','-O1',
            '-Wl,--rpath=$ORIGIN/../plugins',*flags,'-o',str(d/'with-path.wasm')],
            env=dict(env,EM_LLVM_ROOT=str(tools)),check=True)
        (d/'runtime-leaf.bin').write_bytes((d/'libleaf.so').read_bytes())
        (d/'libleaf.so').unlink()
        subprocess.run([emcc,str(d/'dependency-main.c'),'-sMAIN_MODULE=2','-sENVIRONMENT=node',
            '--embed-file',str(d/'runtime-leaf.bin')+'@/plugins/libleaf.so',
            '--embed-file',str(d/'with-path.wasm')+'@/modules/with-path.wasm',
            '--embed-file',str(d/'dependent.wasm')+'@/modules/no-path.wasm',
            *flags,'-o',str(d/'path-main.js')],
            env=dict(env,EM_LLVM_ROOT=str(tools if a.main_linker else sdk/'upstream/bin')),check=True)
        result=subprocess.run([node,str(d/'path-main.js'),'/modules/with-path.wasm'],text=True,capture_output=True,timeout=60)
        assert result.returncode==0,(result.stdout,result.stderr)
        assert result.stdout.strip()=='answer=42',result.stdout
        missing=subprocess.run([node,str(d/'path-main.js'),'/modules/no-path.wasm'],text=True,capture_output=True,timeout=60)
        assert missing.returncode!=0,'dependency unexpectedly found without runtime path'
        print('PASS: Emscripten $ORIGIN runtime path '+('memory64/table64' if wide else 'wasm32'),flush=True)
