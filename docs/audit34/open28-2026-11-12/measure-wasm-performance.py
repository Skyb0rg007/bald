#!/usr/bin/env python3
"""Root-only separate WASM controls46/47: --out FRESH [--preflight-only]."""
import argparse,ast,datetime,hashlib,json,os,re,shutil,statistics,subprocess,sys,traceback
from pathlib import Path
from wasm_runtime_environment import compiler_runtime,pinned_environment,environment_record,guard_environment
sys.dont_write_bytecode=True
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path);p.add_argument('--preflight-only',action='store_true');a=p.parse_args()
r=Path(__file__).resolve().parent;read=lambda p:json.loads(Path(p).read_text());sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
master_path=r/'performance-plan.json';master=read(master_path);plan_path=r/'wasm-performance-plan.json';plan=read(plan_path);base=read(r/'baseline-build-receipt.json');receipt=read(r/'candidate-build-receipt.json')
assert master['frozen'] is (not a.preflight_only) and base['baseline_ready'] and receipt['candidate_build_status']=='ready'
assert plan['baseline_source']==base['baseline_source']==receipt['baseline_source'] and plan['baseline_binary_sha256']==base['baseline_binary_sha256']
assert plan['pairs']==3 and plan['order']==['AB','BA','AB'] and plan['strict_instruction_budget_percent']==1.0
assert plan['metric']=='Ir' and plan['trace_children'] is False and plan['strict_byte_equality'] is True
if not a.preflight_only:
 assert master['metadata_sha256']['wasm-performance-plan.json']==sha(plan_path)
 candidate_preflight=read(r/'wasm-candidate-preflight.json');assert candidate_preflight['status']=='passed' and candidate_preflight['qualified_source_commit']==receipt['qualified_source_commit']
bins=dict(baseline=Path(base['baseline_binary']).resolve(strict=True),candidate=Path(receipt['candidate_binary']).resolve(strict=True));expected=dict(baseline=base['baseline_binary_sha256'],candidate=receipt['candidate_binary_sha256'])
inputs={str(p):sha(p) for p in [master_path,plan_path,r/'baseline-build-receipt.json',r/'candidate-build-receipt.json']}
for name,digest in plan['helper_sha256'].items():assert sha(r/name)==digest
for name,digest in plan['fixture_sha256'].items():assert sha(r/name)==digest
nodes=[n for n in ast.walk(ast.parse((r/'measure.py').read_text())) if isinstance(n,ast.FunctionDef) and n.name in {'production_path','changed_production_paths','verify_snapshot'}];assert len(nodes)==3
namespace=dict(Path=Path,subprocess=subprocess,hashlib=hashlib,json=json,receipt=receipt,digest=sha);exec(compile(ast.Module(body=nodes,type_ignores=[]),'<original complete source guard>','exec'),namespace)
stats=lambda p:(p.stat().st_dev,p.stat().st_ino,p.stat().st_nlink,p.stat().st_size)
identities={name:stats(path) for name,path in bins.items()};assert all(v[2]==1 for v in identities.values())
runtime=plan['runtime_llvm'];assert runtime==compiler_runtime(plan['compiler'])
env=pinned_environment(dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1',LANG='C',LC_ALL='C',TZ='UTC',VALGRIND_LIB=plan['valgrind_lib']),runtime)
actual_environment=environment_record(env,not a.preflight_only)
def guard():
 guard_environment(env,runtime)
 assert environment_record(env,not a.preflight_only)==actual_environment
 assert all(sha(path)==digest for path,digest in inputs.items());namespace['verify_snapshot']()
 assert all(sha(r/name)==digest for name,digest in plan['helper_sha256'].items())
 assert all(sha(r/name)==digest for name,digest in plan['fixture_sha256'].items())
 assert all(sha(path)==expected[name] and stats(path)==identities[name] for name,path in bins.items())
 assert sha(plan['valgrind'])==plan['valgrind_sha256'] and all(sha(path)==digest for path,digest in plan['valgrind_backend_sha256'].items())
 assert sha(plan['node'])==plan['node_sha256'] and sha(plan['reference_lld'])==plan['reference_lld_sha256']
guard();root=a.out.resolve();assert Path('/dev/shm') in root.parents and not root.exists();root.mkdir();work=root/'working';work.mkdir()
for name in ['native.o','lto.o','exports.rsp','oracle.mjs']:shutil.copy2(r/'wasm-performance-fixtures'/name,work/name)
report=dict(status='running',scope='Only supplementalWASM46/47; original45 remain separate unchanged controls',counter_measurement=not a.preflight_only,qualified_source_commit=receipt['qualified_source_commit'],baseline_source=base['baseline_source'],binary_sha256=expected,pairs=1 if a.preflight_only else 3,order=['AB'] if a.preflight_only else plan['order'],metric='Ir',trace_children=False,strict_instruction_budget_percent=1.0,strict_byte_equality=True,controls=[],runs=[],plan_sha256=sha(plan_path),raw_outputs_oracles_counters_retained=True,runtime_llvm=runtime,actual_runtime_environment=actual_environment)
def save():(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
def fail(kind,error,tb):
 report.update(status='blocked-or-failed',failure=dict(kind=kind.__name__,message=str(error),traceback=''.join(traceback.format_exception(kind,error,tb))));save();sys.__excepthook__(kind,error,tb)
sys.excepthook=fail;save()
for case in plan['cases']:
 mode=case['mode'];counts={arm:[] for arm in bins};outputs={arm:[] for arm in bins};case_runs=[]
 for pair,order in enumerate(report['order']):
  for letter in order:
   arm='baseline' if letter=='A' else 'candidate';guard();label=f'{mode}-pair{pair}-{arm}';directory=root/label;directory.mkdir();output=work/(mode+'.wasm');output.unlink(missing_ok=True)
   command=[str(bins[arm]),*case['arguments']]
   counter=directory/'instructions.cg'
   if not a.preflight_only:command=[plan['valgrind'],'--tool=callgrind','--trace-children=no',f'--callgrind-out-file={counter}',*command]
   process=subprocess.run(command,cwd=work,env=env,capture_output=True);(directory/'link.stdout').write_bytes(process.stdout);(directory/'link.stderr').write_bytes(process.stderr)
   row=dict(control=case['name'],pair=pair,arm=arm,command=command,cwd=str(work),returncode=process.returncode,actual_runtime_environment=environment_record(env,not a.preflight_only),raw_stdout=str(directory/'link.stdout'),raw_stderr=str(directory/'link.stderr'));report['runs'].append(row);case_runs.append(row);save();assert process.returncode==0
   shutil.copy2(output,directory/'output.wasm');digest=sha(output);outputs[arm].append(digest)
   oracle=subprocess.run([plan['node'],'oracle.mjs',mode+'.wasm'],cwd=work,env=env,capture_output=True);(directory/'oracle.stdout').write_bytes(oracle.stdout);(directory/'oracle.stderr').write_bytes(oracle.stderr);assert oracle.returncode==0;proof=json.loads(oracle.stdout);assert proof['status']=='passed' and proof['called_exported_functions']==1000 and proof['sum']==8494500
   assert digest==case['baseline_output_sha256'],'Unnormalized measured output differs from the frozen baseline output'
   row.update(output_sha256=digest,output_bytes=output.stat().st_size,oracle=proof,oracle_stdout_sha256=sha(directory/'oracle.stdout'))
   if not a.preflight_only:
    text=counter.read_text();assert re.findall(r'^events:\s*(.+)$',text,re.M)==['Ir'];values=re.findall(r'^summary:\s*(\d+)\s*$',text,re.M);assert len(values)==1 and int(values[0])>0
    value=int(values[0]);counts[arm].append(value);row.update(instructions=value,raw_callgrind=str(counter),raw_callgrind_sha256=sha(counter))
   guard();save();print(label,'Node1000 values passed',row.get('instructions','unmeasured'),flush=True)
 byte_equal=len(set(outputs['baseline']+outputs['candidate']))==1;assert byte_equal
 delta=None if a.preflight_only else statistics.median(c/b-1 for b,c in zip(counts['baseline'],counts['candidate']))*100
 accepted=byte_equal and (a.preflight_only or delta<1.0)
 result=dict(name=case['name'],status='accepted' if accepted else 'rejected',instructions=counts,output_sha256=outputs,outputs_byte_identical=byte_equal,paired_median_percent=delta,all_Node1000_value_oracles_passed=True,reference_LLD23_preflight_retained=True,positive_parent_ir_traces=0 if a.preflight_only else 6)
 report['controls'].append(result);save()
guard();passed=all(c['status']=='accepted' for c in report['controls']);report.update(status='passed' if a.preflight_only and passed else 'accepted' if passed else 'rejected',control_count=2,collected_traces=0 if a.preflight_only else 12,all_correctness_oracles_passed=True,outputs_byte_identical=True,source_and_binary_guards_verified_before_after_every_arm=True,maximum_increase=None if a.preflight_only else max(report['controls'],key=lambda c:c['paired_median_percent']),recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat());save()
if a.preflight_only and passed:
 (r/'wasm-candidate-preflight.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],controls=2,collected_traces=report['collected_traces'],report=str(root/'report.json'))));sys.exit(0 if passed else 1)
