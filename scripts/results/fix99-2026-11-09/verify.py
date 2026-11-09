import argparse,concurrent.futures,hashlib,json,os,pathlib,re,signal,subprocess,time,tomllib
root=pathlib.Path.cwd();folder=root/'target/fix99';p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,required=True);p.add_argument('--debug',type=pathlib.Path);p.add_argument('--phase',choices=['first','second','all'],default='all');p.add_argument('--output',type=pathlib.Path,required=True);args=p.parse_args()
sha=lambda x:hashlib.sha256(pathlib.Path(x).read_bytes()).hexdigest()
selected=json.loads((folder/'selection.json').read_text())['tests'];pe=json.loads((root/'target/fix99-pe-current-harnesses/artifacts.json').read_text());units={}
for target,exe,source in json.loads((folder/'current-unit-artifacts.json').read_text()):
 pkg=tomllib.loads((root/'crates'/pathlib.Path(source).relative_to(root).parts[1]/'Cargo.toml').read_text())['package']['name'];units[pkg,target]=exe
records=[];hashes={};binaries={str(args.binary.resolve()):sha(args.binary)}
for r in selected:
 if args.phase=='second' and r['name'] in {'native_auto_import_rows_grow_shrink_and_replay_table_bound_consumers','archived_auto_import_sites_preserve_sources_through_table_changes','archive_common_providers_coalesce_grow_align_retire_and_restore_imports','common_providers_coalesce_grow_align_retire_and_restore_imports','mixed_nonsection_providers_coalesce_select_retire_and_restore_imports'}:continue
 if args.phase=='first':
  if r['target'] in ['audit34_scale','audit34_relax','audit34_panichunt']:continue
  if r['target']=='audit34_tlslayout' and not r['name'].startswith('a34_tlslayout_04'):continue
  if r['target']=='audit34_ppc64' and not r['name'].startswith('gnu_ppc64') and '02' not in r['name']:continue
  if r['target']=='audit34_fixregress3' and r['name']=='gnu_aarch64_static_pie_adr_to_an_unbound_weak_symbol_links':continue
 if r['target']=='audit34_panichunt' and not args.debug:continue
 case=dict(r)
 case['candidate_binary']=str((args.debug if r['target']=='audit34_panichunt' else args.binary).resolve())
 if case['candidate_binary'] not in binaries:binaries[case['candidate_binary']]=sha(case['candidate_binary'])
 if r['test_style']=='statically-linked-library':
  case['executable']=units[r['package'],r['target']];case['verification_style']='rebuilt library, identical test source'
  assert sha(root/r['source'])==r['source_sha256']
 elif r['name']=='gnu_discard_statement_phdrs_are_inherited':
  case['executable']='/tmp/fix99-audit34-fixregress4-corrected';case['verification_style']='GNU2.44-confirmed orphan membership oracle correction'
 elif r['target'] in pe:
  case['executable']=pe[r['target']];case['verification_style']='corrected i686 fixture, unchanged assertions'
 else:
  case['executable']=r['baseline_executable'];case['verification_style']='identical frozen CLI harness'
 hashes[case['executable']]=sha(case['executable']);records.append(case)
meta=dict(binaries_sha256=binaries,harness_sha256=hashes,phase=args.phase,records=[])
print('Running',len(records),'selected methods',flush=True)
def run(case):
 start=time.monotonic();env=dict(os.environ,CARGO_BIN_EXE_bald=case['candidate_binary'],BALD_REFERENCE_GNU_LD='/usr/bin/ld')
 proc=subprocess.Popen([case['executable'],'--exact',case['name'],'--nocapture','--test-threads=1'],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',start_new_session=True)
 try:
  stdout,stderr=proc.communicate(timeout=600 if case['target'].startswith('incremental_pe_') else 240);output=stdout+stderr
  skipped=bool(re.search(r'(?im)^\s*skipp?(?:ing|ed)?\b',output)) or '1 ignored;' in output
  status='skipped' if skipped else 'passed' if proc.returncode==0 and '1 passed;' in output else 'failed' if proc.returncode and '1 failed;' in output else 'process-error'
 except subprocess.TimeoutExpired:
  os.killpg(proc.pid,signal.SIGKILL);stdout,stderr=proc.communicate();output=stdout+stderr;status='timeout'
 return dict(case,status=status,returncode=proc.returncode,seconds=time.monotonic()-start,output=output)
def save(record):
 meta['records'].append(record);temp=args.output.with_suffix('.tmp');temp.write_text(json.dumps(meta,indent=2)+'\n');temp.replace(args.output)
 print(record['status'].upper(),record['package'],record['target'],record['name'],flush=True)
normal=[r for r in records if r['target']!='audit34_scale'];scale=[r for r in records if r['target']=='audit34_scale']
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
 for result in pool.map(run,normal):save(result)
for case in scale:save(run(case))
assert all(sha(path)==digest for path,digest in binaries.items())
assert all(sha(path)==digest for path,digest in hashes.items())
from collections import Counter
print(dict(Counter(r['status'] for r in meta['records'])),flush=True)
