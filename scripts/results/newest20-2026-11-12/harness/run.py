#!/usr/bin/env python3
"""Run the frozen twenty regressions and declared preservation methods."""
import argparse,hashlib,json,os,pathlib,re,subprocess,time
import preflight
p=argparse.ArgumentParser();p.add_argument('--binary',required=True,type=pathlib.Path);p.add_argument('--label',required=True);p.add_argument('--log-dir',required=True,type=pathlib.Path);p.add_argument('--artifacts',default='/tmp/newest20-harness-build.jsonl',type=pathlib.Path);p.add_argument('--suite',action='append');p.add_argument('--all',action='store_true',help='Run 50 exact methods across ten suites, including declared preservation cases');p.add_argument('--timeout',type=int,default=300);a=p.parse_args()
here=pathlib.Path(__file__).resolve().parent
executables={}
for line in a.artifacts.read_text().splitlines():
 try:row=json.loads(line)
 except json.JSONDecodeError:continue
 if row.get('reason')=='compiler-artifact' and row.get('executable'):
  executables[row['target']['name']]=row['executable']
selected={}
for suite in ['audit46_scriptharness','audit46_gnupeharness','audit46_relocharness','audit46_relocatableharness','audit45_coffharness']:
 selected[suite]=re.findall(r'#\[test\]\s*fn (\w+)',(here/'canonical'/f'{suite}.rs').read_text())
selected['audit34_pegnu']=['gnu_pe_idata_is_read_only']
selected['audit45_wasmharness']=['wasm_lto_weak_definition_does_not_replace_an_earlier_shared_library_definition','wasm_whole_archive_does_not_load_start_lib_objects','wasm_bitcode_definition_satisfies_references_with_different_import_modules']
assert sum(map(len,selected.values()))==20
original_selection={(suite, method) for suite, methods in selected.items() for method in methods}
selected['audit47_gnupedelay']=['gnu_pe_delay_loaded_call_writes_its_address_slot']
if a.all:
 for suite in selected:
  selected[suite]=re.findall(r'#\[test\]\s*fn (\w+)',(here/'canonical'/f'{suite}.rs').read_text())
selected['audit47_gnupeharness']=['gnu_auto_import_of_data_from_an_import_library_links']
selected['audit42_script']=re.findall(r'#\[test\]\s*fn (\w+)',(here/'canonical'/'audit42_script.rs').read_text())
a.log_dir.mkdir(parents=True,exist_ok=True)
active_suites=[suite for suite in selected if not a.suite or suite in a.suite]
if not active_suites:
 raise SystemExit('No selected suites; refusing an empty qualification')
prerequisites=preflight.check(active_suites,json.loads((here/'manifest.json').read_text()))
(a.log_dir/'preflight.json').write_text(json.dumps(prerequisites,indent=2)+'\n')
if prerequisites['status']!='passed':
 raise SystemExit('Blocked canonical prerequisites: '+str(prerequisites['errors']))
binary=a.binary.resolve();env=os.environ.copy();env['CARGO_BIN_EXE_bald']=str(binary);env['BALD_CACHE']='0';env['BALD_REQUIRE_NATIVE_LTO']='1'
result={'preflight':prerequisites,'label':a.label,'binary':str(binary),'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'manifest':json.loads((here/'manifest.json').read_text()),'cases':[],'harness_executables':{suite:{'path':executables[suite],'sha256':hashlib.sha256(pathlib.Path(executables[suite]).read_bytes()).hexdigest()} for suite in selected if not a.suite or suite in a.suite},'harness_lock_sha256':hashlib.sha256((here/'Cargo.lock').read_bytes()).hexdigest()}
for suite,methods in selected.items():
 if a.suite and suite not in a.suite:continue
 for method in methods:
  cmd=[executables[suite],'--exact',method,'--nocapture'];started=time.monotonic();log=a.log_dir/f'{suite}--{method}.log'
  try:
   out=subprocess.run(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=a.timeout)
   text=out.stdout.decode(errors='replace');code=out.returncode
   status='failed' if code else ('blocked' if re.search(r'\bskipping\b',text,re.I) else 'passed')
   if code==0 and not re.search(r'test result: ok\. 1 passed;',text):status='blocked'
  except subprocess.TimeoutExpired as error:
   text=(error.stdout or b'').decode(errors='replace');code=None;status='timeout'
  log.write_text(text)
  item={'suite':suite,'method':method,'scope':'selected' if (suite,method) in original_selection else ('later-preservation' if suite=='audit47_gnupeharness' else 'expanded-preservation' if suite=='audit42_script' else 'preservation'),'command':cmd,'status':status,'exit_code':code,'seconds':time.monotonic()-started,'log':str(log)}
  result['cases'].append(item);print(json.dumps(item),flush=True)
  (a.log_dir/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
exit(0 if all(x['status']=='passed' for x in result['cases']) else 1)
