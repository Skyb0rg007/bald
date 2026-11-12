#!/usr/bin/env python3
"""Root-only compile/freeze and actual122 Node+LLD23 baseline probes; no counters."""
import argparse,datetime,hashlib,json,os,shutil,subprocess
from pathlib import Path
from wasm_runtime_environment import compiler_runtime,pinned_environment,environment_record
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',required=True,type=Path);a=p.parse_args()
r=Path(__file__).resolve().parent;master=json.loads((r/'performance-plan.json').read_text());assert master['frozen'] is False
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest();read=lambda p:json.loads(Path(p).read_text())
base=read(r/'baseline-build-receipt.json');assert base['baseline_ready'] and sha(base['baseline_binary'])==base['baseline_binary_sha256']
work=a.work.resolve();assert Path('/dev/shm') in work.parents and not work.exists();work.mkdir()
env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1',LANG='C',LC_ALL='C',TZ='UTC');root=r/'wasm-performance-fixtures'
for name in ['strong1000.c','exports.rsp','oracle.mjs']:shutil.copy2(root/name,work/name)
clang=Path(shutil.which('clang')).resolve(strict=True);runtime=compiler_runtime(clang);env=pinned_environment(env,runtime);node=Path(shutil.which('node')).resolve(strict=True)
lld=Path('/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld').resolve(strict=True)
reference=work/'wasm-ld';reference.symlink_to(lld)
def run(command,label):
 result=subprocess.run(list(map(str,command)),cwd=work,env=env,capture_output=True);(work/(label+'.stdout')).write_bytes(result.stdout);(work/(label+'.stderr')).write_bytes(result.stderr);assert result.returncode==0,(command,result.returncode,result.stderr);return result
version=run([reference,'--version'],'lld-version').stdout.decode().strip();assert 'LLD 23.' in version
commands=[];cases=[]
for mode in ['native','lto']:
 command=[str(clang),'--target=wasm32-unknown-unknown','-O2','-ffunction-sections','-fdata-sections','-fno-ident',*(['-flto'] if mode=='lto' else []),'-c','strong1000.c','-o',mode+'.o'];run(command,'compile-'+mode);commands.append(command)
 for linker,label,extra in [(reference,'reference',[]),(Path(base['baseline_binary']),'baseline',['--wasm','--threads=1','--stats'])]:
  args=[*extra,'--no-entry','--strip-all','@exports.rsp',mode+'.o','-o',mode+'.wasm'];run([linker,*args],mode+'-'+label+'-link');proof=json.loads(run([node,'oracle.mjs',mode+'.wasm'],mode+'-'+label+'-oracle').stdout);assert proof['status']=='passed' and proof['called_exported_functions']==1000 and proof['sum']==8494500;shutil.copy2(work/(mode+'.wasm'),root/(mode+'-'+label+'.wasm'))
 shutil.copy2(work/(mode+'.o'),root/(mode+'.o'))
 cases.append(dict(name='wasm-strong-exports1000-'+mode,mode=mode,input=mode+'.o',arguments=['--wasm','--threads=1','--stats','--no-entry','--strip-all','@exports.rsp',mode+'.o','-o',mode+'.wasm'],reference_arguments=['--no-entry','--strip-all','@exports.rsp',mode+'.o','-o',mode+'.wasm'],baseline_output_sha256=sha(root/(mode+'-baseline.wasm')),reference_output_sha256=sha(root/(mode+'-reference.wasm'))))
plan=dict(status='Baseline122 compiled inputs and Node1000/LLD23 probes passed; candidate/counters pending',scope='Separate controls46and47; does not replace or mutate any original45 controls',baseline_source=base['baseline_source'],baseline_binary=base['baseline_binary'],baseline_binary_sha256=base['baseline_binary_sha256'],pairs=3,order=['AB','BA','AB'],strict_instruction_budget_percent=1.0,metric='Ir',trace_children=False,strict_byte_equality=True,valgrind='/workspace/tooling/valgrind/usr/bin/valgrind',valgrind_sha256=sha('/workspace/tooling/valgrind/usr/bin/valgrind'),valgrind_backend_sha256={str(p):sha(p) for p in [Path('/workspace/tooling/valgrind/usr/bin/valgrind.bin'),Path('/workspace/tooling/valgrind/usr/libexec/valgrind/callgrind-amd64-linux'),Path('/workspace/tooling/valgrind/usr/libexec/valgrind/vgpreload_core-amd64-linux.so')]},valgrind_lib='/workspace/tooling/valgrind/usr/libexec/valgrind',node=str(node),node_sha256=sha(node),compiler=str(clang),compiler_sha256=sha(clang),reference_lld=str(lld),reference_lld_sha256=sha(lld),reference_version=version,compile_commands=commands,cases=cases,fixture_sha256={str(p.relative_to(r)):sha(p) for p in root.iterdir() if p.is_file()},helper_sha256={n:sha(r/n) for n in ['prepare-wasm-performance.py','measure-wasm-performance.py','wasm_runtime_environment.py']},runtime_llvm=runtime,actual_prepare_environment=environment_record(env,False),preflight_work=str(work),instrumentation_boundary='Parent bald CallgrindIr only; compiler/Node/oracle/reference work outside counters. In-process LTO counted; child workers excluded; no elapsed-time claim.',recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
assert sha(base['baseline_binary'])==base['baseline_binary_sha256'];(r/'wasm-performance-plan.json').write_text(json.dumps(plan,indent=2)+'\n');print('Native/fullLTO1000strongexport baselineNode+LLD23 passed; no counters collected')
