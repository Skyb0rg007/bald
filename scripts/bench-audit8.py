#!/usr/bin/env python3
"""Audit8 paired diagnostics: BASELINE CANDIDATE CANDIDATE_REVISION OUTPUT_JSON.

Control source: 7ab9a4b1c2. Build both with --profile ci-test,
CARGO_INCREMENTAL=0 and CARGO_PROFILE_CI_TEST_DEBUG=0. Run after builds/tests
finish in the managed /workspace environment (source tooling/bald-env.sh).
Optional --case=NAME selects a cell; --verify-only checks fixture links.
Fixtures and raw Callgrind files remain in /workspace/audit8-performance.
"""
import pathlib, subprocess, os, sys, json, hashlib, statistics, time, re, shutil, random, datetime
root=pathlib.Path('/workspace/audit8-performance');root.mkdir(exist_ok=True)
cpus=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpus[0]})
env=os.environ.copy();env.update(BALD_CACHE='0',RAYON_NUM_THREADS='1',VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
def run(cmd):
 p=subprocess.run(list(map(str,cmd)),cwd=root,env=env,capture_output=True)
 if p.returncode: raise RuntimeError(str(cmd)+'\n'+p.stderr.decode())
 return p

def obj(name,source,target='x86_64-linux-gnu'):
 p=root/(name+'.s');p.write_text(source);o=p.with_suffix('.o');run(['clang','-target',target,'-c',p,'-o',o]);return str(o)
# Large relocation/symbol tables, archive extraction, many script descriptions,
# and the three supported native formats exercise the affected pipelines.
dense=obj('dense','.text\n.globl _start\n_start: ret\n'+''.join(f'.globl fn{i}\nfn{i}: ret\n' for i in range(12000))+'.data\n'+''.join(f'.quad fn{i%12000}\n' for i in range(100000)))
start=obj('start','.text\n.globl _start\n_start: call f0\nret\n')
members=[]
for i in range(128): members.append(obj('member'+str(i),f'.text\n.globl f{i}\nf{i}: '+(f'call f{i+1}\n' if i<127 else '')+'ret\n'))
archive=root/'members.a';run(['llvm-ar','rcs',archive,*members])
sect=obj('sections','.globl _start\n.text\n_start: ret\n'+''.join(f'.section .custom{i},"aw"\n.quad {i}\n' for i in range(256)))
script=root/'sections.ld';script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) }\n'+''.join(f'.custom{i} : {{ *(.custom{i}) }}\n' for i in range(256))+'}\n')
macho=obj('macho','.text\n.globl _get\n_get:\n'+('movq _f@GOTPCREL(%rip), %rax\n'*2000)+'ret\n.globl _f\n_f: ret\n.subsections_via_symbols\n','x86_64-apple-macos11')
pe=obj('pe','.text\n.globl entry\nentry: ret\n'+''.join(f'.globl f{i}\n.def f{i}; .scl 2; .type 32; .endef\nf{i}: ret\n' for i in range(256)),'x86_64-windows-msvc')
cases={'elf-dense':('bald',[dense]),'elf-archive':('bald',[start,str(archive)]),'elf-script256':('ld.lld',['-T',str(script),sect]),'macho-got2000':('ld64.lld',['-dylib','-arch','x86_64','-platform_version','macos','11','11','-no_uuid',macho]),'pe-symbol256':('lld-link',['/dll','/noentry','/nodefaultlib',pe,*[f'/export:f{i}' for i in range(256)]])}
for i,member in enumerate(members):
 (root/f'libwrapped{i}.so').write_text(f'INPUT({member})\n')
cases['elf-script-libraries128']=('bald',[start,'-L'+str(root),*[f'-lwrapped{i}' for i in range(128)]])
pestart=obj('pestart','.text\n.globl entry\nentry: call f0\nret\n','x86_64-w64-windows-gnu')
pemembers=[]
for i in range(128): pemembers.append(obj('pemember'+str(i),f'.text\n.globl f{i}\nf{i}: '+(f'call f{i+1}\n' if i<127 else '')+'ret\n','x86_64-w64-windows-gnu'))
pearchive=root/'pemembers.a';run(['llvm-ar','rcs',pearchive,*pemembers])
cases['pe-gnu-archive128']=('bald',['-m','i386pep','--no-insert-timestamp','--entry','entry',pestart,str(pearchive)])
pefanout=obj('pefanout','.text\n.globl entry\nentry:\n'+''.join(f'call f{i}\n' for i in range(128))+'ret\n','x86_64-w64-windows-gnu')
cases['pe-gnu-archive128fanout']=('bald',['-m','i386pep','--no-insert-timestamp','--entry','entry',pefanout,str(pearchive)])
bins={k:pathlib.Path(v).resolve() for k,v in zip(('baseline','candidate'),sys.argv[1:3])}
drivers={}
for arm,path in bins.items():
 folder=root/arm;folder.mkdir(exist_ok=True);drivers[arm]={}
 for name in ('bald','ld.lld','ld64.lld','lld-link'):
  p=folder/name;p.unlink(missing_ok=True);p.symlink_to(path);drivers[arm][name]=str(p)
source_diff=subprocess.run(['git','diff','HEAD','--binary'],cwd='/workspace/bald',capture_output=True,check=True).stdout
input_hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file() and p.suffix in ('.s','.o','.a','.ld','.so')}
cpu_model=next((line.split(':',1)[1].strip() for line in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')),None)
report={'measured_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'cpu_model':cpu_model,'kernel':os.uname().release,'input_sha256':input_hashes,'candidate_worktree_diff_sha256':hashlib.sha256(source_diff).hexdigest(),'cpu_affinity':cpus[0],'baseline_revision':'7ab9a4b1c2','candidate_revision':sys.argv[3], 'profile':'ci-test, CARGO_INCREMENTAL=0 CARGO_PROFILE_CI_TEST_DEBUG=0; one thread, cache off, no fork','runner_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'binary_sha256':{k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in bins.items()},'cases':{},'limitations':'Targeted synthetic workload diagnostics on shared cloud host. Does not establish universal performance parity.'}
valgrind='/workspace/tooling/valgrind/usr/bin/valgrind'
selected={arg.split('=',1)[1] for arg in sys.argv[5:] if arg.startswith('--case=')}
for case,(name,args) in cases.items():
 if selected and case not in selected: continue
 commands={arm:[drivers[arm][name],'--no-fork','--threads=1',*args,*([f'/out:{root}/image'] if name=='lld-link' else ['-o',str(root/'image')])] for arm in bins}
 hashes={arm:[] for arm in bins};counts={arm:[] for arm in bins};times={arm:[] for arm in bins}
 for arm in bins: run(commands[arm])
 if '--verify-only' in sys.argv:
  print(case,'verified',flush=True);continue
 aa_pairs=[]
 for pair in range(10):
  t=time.perf_counter_ns();run(commands['baseline']);first=time.perf_counter_ns()-t
  t=time.perf_counter_ns();run(commands['baseline']);second=time.perf_counter_ns()-t
  aa_pairs.append([first,second])
 for pair in range(3):
  for arm in (('baseline','candidate') if pair%2==0 else ('candidate','baseline')):
   cg=root/f'{case}-{pair}-{arm}.cg';run([valgrind,'--tool=callgrind',f'--callgrind-out-file={cg}',*commands[arm]])
   counts[arm].append(int(re.search(r'^summary: (\d+)',cg.read_text(),re.M)[1]));hashes[arm].append(hashlib.sha256((root/'image').read_bytes()).hexdigest())
 for pair in range(40):
  for arm in (('baseline','candidate') if pair%2==0 else ('candidate','baseline')):
   t=time.perf_counter_ns();run(commands[arm]);times[arm].append(time.perf_counter_ns()-t)
 delta=statistics.median([b/a-1 for a,b in zip(counts['baseline'],counts['candidate'])])*100
 ratios=[b/a-1 for a,b in zip(times['baseline'],times['candidate'])]
 time_delta=statistics.median(ratios)*100
 rng=random.Random(23);bootstrap=sorted(statistics.median(rng.choices(ratios,k=len(ratios)))*100 for _ in range(5000))
 report['cases'][case]={'baseline_aa_wall_ns':aa_pairs,'baseline_aa_paired_median_percent':statistics.median(b/a-1 for a,b in aa_pairs)*100,'arguments':args,'instructions':counts,'wall_ns':times,'paired_median_instruction_percent':delta,'paired_median_wall_percent':time_delta,'paired_bootstrap_wall_95_percent':[bootstrap[125],bootstrap[4874]],'output_sha256':hashes,'outputs_equal':len(set(hashes['baseline']+hashes['candidate']))==1}
 print(case,delta,time_delta,flush=True)
 pathlib.Path(sys.argv[4]).write_text(json.dumps(report,indent=2)+'\n')
