#!/usr/bin/env python3
"""Compare baseline/candidate instructions: BASELINE CANDIDATE OUTPUT_DIRECTORY."""
import os, subprocess, pathlib, json, re, statistics, hashlib, sys, shutil
root=pathlib.Path(sys.argv[3]).resolve();root.mkdir(parents=True,exist_ok=True)
env=os.environ.copy();env.update(BALD_CACHE='0',RAYON_NUM_THREADS='1')
valgrind=shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
if pathlib.Path('/workspace/tooling/valgrind/usr/libexec/valgrind').is_dir():
 env['VALGRIND_LIB']='/workspace/tooling/valgrind/usr/libexec/valgrind'
def run(args):
 p=subprocess.run(list(map(str,args)),env=env,cwd=root,capture_output=True)
 if p.returncode: raise RuntimeError(str(args)+'\n'+p.stderr.decode())
 return p

def obj(name,text,target):
 p=root/(name+'.s');p.write_text(text);o=p.with_suffix('.o');run(['clang','-target',target,'-c',p,'-o',o]);return str(o)
elf=obj('elf','.text\n.globl _start\n_start: ret\n.data\n.quad 1\n','x86_64-linux-gnu')
macho=obj('macho','.text\n.globl _get\n_get:\n'+''.join('movq _f@GOTPCREL(%rip), %rax\n' for i in range(2000))+'ret\n.globl _f\n_f: ret\n.subsections_via_symbols\n','x86_64-apple-macos11')
pe=obj('pe','.text\n.globl entry\nentry: ret\n'+''.join(f'.globl f{i}\n.def f{i}; .scl 2; .type 32; .endef\nf{i}: ret\n' for i in range(256)),'x86_64-windows-msvc')
script=root/'memory.ld';script.write_text('MEMORY { ROM (rx) : ORIGIN = 0x10000, LENGTH = 0x1000\n RAM (rwx) : ORIGIN = 0x20000, LENGTH = 0x1000 }\n SECTIONS { .text : { *(.text) } > ROM .data : { *(.data) } > RAM AT> ROM }')
cases={'elf':[elf], 'elf-memory':['-T',str(script),elf], 'macho-got':['-dylib','-arch','x86_64','-platform_version','macos','11','11','-no_uuid',macho], 'pe-cfg':['/dll','/noentry','/nodefaultlib','/guard:cf',pe,*[f'/export:f{i}' for i in range(256)]], 'pe':['/dll','/noentry','/nodefaultlib',pe]}
riscv=obj('riscv','.text\n.globl _start\n_start: ret\n.data\n.quad 1\n','riscv64-linux-gnu')
ppc=obj('ppc','.text\n.globl _start\n_start: beq 0, target\nblr\n.globl target\ntarget: blr\n','powerpc64le-linux-gnu')
arm=obj('arm','.syntax unified\n.cpu cortex-m3\n.thumb\n.text\n.globl f\n.thumb_func\nf: bl ext\nbx lr\n','thumbv7m-none-eabi')
cases.update({'riscv':[riscv], 'ppc64':[ppc], 'thumb2-plt':['-shared',arm]})
versions=obj('versions','.text\n'+''.join(f'.globl f{i}\n.type f{i},@function\nf{i}: ret\n.symver f{i},alias{i}@@V\n' for i in range(2000)),'x86_64-linux-gnu')
version_script=root/'versions.ld';version_script.write_text('V { global: *; };\n')
cases['elf-default-versions']=['-shared',f'--version-script={version_script}',versions]
bins={k:pathlib.Path(v).resolve() for k,v in zip(['baseline','candidate'],sys.argv[1:3])}
report={'source_baseline':'8d79596e0c666f1ac145200645751534de2cda30','profile':'ci-test, default features','pairs':3,'binaries':{k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in bins.items()},'cases':{}}
for case,args in cases.items():
 counts={k:[] for k in bins}; hashes={k:[] for k in bins}
 for pair in range(3):
  for arm in (['baseline','candidate'] if pair%2==0 else ['candidate','baseline']):
   folder=root/arm;folder.mkdir(exist_ok=True)
   driver=folder/('ld64.lld' if case.startswith('macho') else 'lld-link' if case.startswith('pe') else 'bald')
   driver.unlink(missing_ok=True);driver.symlink_to(bins[arm])
   out=root/'image';log=root/f'{case}-{pair}-{arm}.cg'
   output=[f'/out:{out}'] if case.startswith('pe') else ['-o',str(out)]
   run([valgrind,'--tool=callgrind',f'--callgrind-out-file={log}',str(driver),'--no-fork','--threads=1',*args,*output])
   counts[arm].append(int(re.search(r'^summary: (\d+)',log.read_text(),re.M)[1])); hashes[arm].append(hashlib.sha256(out.read_bytes()).hexdigest())
 ratios=[b/a-1 for a,b in zip(counts['baseline'],counts['candidate'])];delta=statistics.median(ratios)*100
 report['cases'][case]={'instructions':counts,'output_sha256':hashes,'outputs_equal':len(set(hashes['baseline']+hashes['candidate']))==1,'paired_median_percent':delta,'pass':delta<1 and len(set(hashes['baseline']+hashes['candidate']))==1};print(case,delta,flush=True)
(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
assert all(c['pass'] for c in report['cases'].values()), [k for k,v in report['cases'].items() if not v['pass']]
