#!/usr/bin/env python3
"""Root-only capture of the one corrected reference-oracle harness; no builds/tests."""
import argparse,datetime,hashlib,json,shutil,subprocess
from pathlib import Path
from canonical_suites import reference_contract,PATH,BASE,sha,read
p=argparse.ArgumentParser(description=__doc__)
for name in ['build-jsonl','private-executable','artifacts','out-artifacts','out-receipt']:p.add_argument('--'+name,required=True,type=Path)
a=p.parse_args();r=Path(__file__).resolve().parent;root=Path('/workspace/bald');producer=Path('/tmp/open46-debug-build')
assert not read(r/'performance-plan.json')['frozen'];assert all(not p.exists() for p in [a.private_executable,a.out_artifacts,a.out_receipt])
m=read(r/'canonical-harness-source-manifest.json');proof=reference_contract(r,m);source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip();assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=producer,text=True).strip()==source
assert sha(root/PATH)==sha(producer/PATH)==proof['adapted_source_sha256']
rows=[json.loads(x) for x in a.build_jsonl.read_text().splitlines() if x.startswith('{')];assert [x['success'] for x in rows if x.get('reason')=='build-finished']==[True]
first=[x for x in rows if x.get('reason')=='compiler-artifact' and x.get('package_id','').startswith('path+file://')];assert first and all(x['manifest_path'].startswith(str(producer)+'/') for x in first)
found=[x for x in first if x.get('executable') and x['target']['name']=='audit44_coffharness' and x['profile']['test']];assert len(found)==1;artifact=found[0];assert artifact['target']['src_path']==str(producer/PATH)
exe=Path(artifact['executable']);assert exe.is_file() and not exe.is_symlink();a.private_executable.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(exe,a.private_executable);a.private_executable.chmod(0o555);assert a.private_executable.stat().st_nlink==1
current=read(a.artifacts);old={x['suite']:x for x in m['original_harnesses']};assert len(current)==59 and len({x['suite'] for x in current})==59
assert all(x==old[x['suite']] for x in current),'Input must retain all59 original harness entries before the single replacement'
receipt=dict(status='ready',source_commit=source,canonical_path=PATH,method=m['reference_oracle_exception']['method'],compiled_source_sha256=proof['adapted_source_sha256'],original_source_sha256=proof['original_source_sha256'],reference_oracle_declaration_sha256=proof['declaration_sha256'],private_executable=str(a.private_executable.resolve()),private_executable_sha256=sha(a.private_executable),private_link_count=1,build_jsonl=str(a.build_jsonl.resolve()),build_jsonl_sha256=sha(a.build_jsonl),build_finished=True,all_firstparty_source_prefixes_verified=True,compiler_artifact=artifact,recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
a.out_receipt.parent.mkdir(parents=True,exist_ok=True);a.out_receipt.write_text(json.dumps(receipt,indent=2)+'\n')
item=dict(suite='audit44_coffharness',executable=str(a.private_executable.resolve()),sha256=sha(a.private_executable),cargo_executable=str(exe),original_source=BASE,compiled_source_commit=source,compiled_source_sha256=proof['adapted_source_sha256'],reference_oracle_declaration_sha256=proof['declaration_sha256'],reference_oracle_build_receipt=dict(path=str(a.out_receipt.resolve()),sha256=sha(a.out_receipt)))
updated=[item if x['suite']=='audit44_coffharness' else x for x in current];a.out_artifacts.parent.mkdir(parents=True,exist_ok=True);a.out_artifacts.write_text(json.dumps(updated,indent=2)+'\n');m['harnesses']=updated;m['status']='58 byte-identical original canonical suites plus1 explicitly audited reference-only oracle correction, captured as one fresh private harness; all product assertions/fixtures/flags preserved';(r/'canonical-harness-source-manifest.json').write_text(json.dumps(m,indent=2)+'\n');print(json.dumps(dict(status='ready',corrected_private_harness=item['executable'],artifact_map=str(a.out_artifacts),preserved_original_harnesses=59,changed_harness_entries=1)))
