#!/usr/bin/env python3
"""Append incremental Mach-O diagnostics: BASELINE CANDIDATE OUTPUT_JSON.

Use the same builds as bench-audit8.py. Seed full incremental links outside
measurement, then verify every measured edit reaches patch-linkedit.
BASELINE CANDIDATE --verify-only prepares and checks the fixture without timing.
"""
import os,pathlib,subprocess,sys,shutil,json,time,hashlib,re,statistics,random
root=pathlib.Path('/workspace/audit8-incr-performance');root.mkdir(exist_ok=True)
env=os.environ.copy();env.update(RAYON_NUM_THREADS='1',VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
cpus=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpus[0]})
def run(cmd):
 p=subprocess.run(list(map(str,cmd)),env=env,cwd=root,capture_output=True)
 if p.returncode: raise RuntimeError(str(cmd)+'\n'+p.stderr.decode())
 return p

def obj(name,source):
 p=root/(name+'.s');p.write_text(source);o=p.with_suffix('.o');run(['clang','-target','x86_64-apple-macos11','-c',p,'-o',o]);return o
main=obj('main','.text\n.globl _get\n_get:\n'+''.join(f'movq _ext{i}@GOTPCREL(%rip), %rax\n' for i in range(512))+'ret\n.data\n.space 65536\n.subsections_via_symbols\n')
old=obj('old','.text\n.globl _helper\n_helper: movl $1,%eax\nret\n.subsections_via_symbols\n')
new=obj('new','.text\n.globl _helper\n_helper: movl $2,%eax\nret\n.subsections_via_symbols\n')
bins={k:pathlib.Path(v).resolve() for k,v in zip(('baseline','candidate'),sys.argv[1:3])};commands={};snaps={};counts={k:[] for k in bins};times={k:[] for k in bins};hashes={k:[] for k in bins}
for arm,binary in bins.items():
 folder=root/arm;shutil.rmtree(folder,ignore_errors=True);folder.mkdir();driver=root/(arm+'-driver');driver.mkdir(exist_ok=True);ld=driver/'ld64.lld';ld.unlink(missing_ok=True);ld.symlink_to(binary)
 helper=folder/'helper.o';shutil.copy2(old,helper)
 commands[arm]=[ld,'--no-fork','--threads=1','--stats','--incremental','-dylib','-arch','x86_64','-platform_version','macos','11','11','-undefined','dynamic_lookup','-install_name','@rpath/libbench.dylib',main,helper,'-o',folder/'image.dylib']
 env['BALD_CACHE']=str(folder/'cache');run(commands[arm]);snapshot=root/(arm+'-snapshot');shutil.rmtree(snapshot,ignore_errors=True);shutil.copytree(folder,snapshot,symlinks=True);snaps[arm]=snapshot

def reset(arm, instrumented=False):
 folder=root/arm;shutil.rmtree(folder);folder.mkdir();shutil.copy2(old,folder/'helper.o');env['BALD_CACHE']=str(folder/'cache');run((['/workspace/tooling/valgrind/usr/bin/valgrind','--tool=callgrind','--callgrind-out-file=/dev/null'] if instrumented else [])+commands[arm]);shutil.copy2(new,folder/'helper.o')
for arm in bins:
 reset(arm);p=run(commands[arm]);(root/(arm+'-verify.log')).write_bytes(p.stderr)
 assert b'patch-linkedit' in p.stderr,(arm,p.stderr.decode())
if '--verify-only' in sys.argv: sys.exit(0)
for pair in range(3):
 for arm in (('baseline','candidate') if pair%2==0 else ('candidate','baseline')):
  reset(arm,True);cg=root/f'{pair}-{arm}.cg';p=run(['/workspace/tooling/valgrind/usr/bin/valgrind','--tool=callgrind',f'--callgrind-out-file={cg}',*commands[arm]])
  assert b'patch-linkedit' in p.stderr,p.stderr.decode()
  counts[arm].append(int(re.search(r'^summary: (\d+)',cg.read_text(),re.M)[1]));hashes[arm].append(hashlib.sha256((root/arm/'image.dylib').read_bytes()).hexdigest())
for pair in range(40):
 for arm in (('baseline','candidate') if pair%2==0 else ('candidate','baseline')):
  reset(arm);t=time.perf_counter_ns();p=run(commands[arm]);times[arm].append(time.perf_counter_ns()-t);assert b'patch-linkedit' in p.stderr,p.stderr.decode()
ratios=[b/a-1 for a,b in zip(times['baseline'],times['candidate'])];rng=random.Random(23);bootstrap=sorted(statistics.median(rng.choices(ratios,k=len(ratios)))*100 for _ in range(5000))
case={'instructions':counts,'wall_ns':times,'paired_median_instruction_percent':statistics.median(b/a-1 for a,b in zip(counts['baseline'],counts['candidate']))*100,'paired_median_wall_percent':statistics.median(ratios)*100,'paired_bootstrap_wall_95_percent':[bootstrap[125],bootstrap[4874]],'output_sha256':hashes,'outputs_equal':len(set(hashes['baseline']+hashes['candidate']))==1,'patch_verified':'patch-linkedit in every iteration; seed fresh incremental output/cache outside measured interval','fixture':'512 unchanged GOT imports,64KiB stable data,one 6-byte helper text edit; x86_64 Mach-O dylib'}
report=json.loads(pathlib.Path(sys.argv[3]).read_text());report['incremental_runner_sha256']=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest();report['cases']['macho-incremental512imports']=case;pathlib.Path(sys.argv[3]).write_text(json.dumps(report,indent=2)+'\n');print(case['paired_median_instruction_percent'],case['paired_median_wall_percent'])
