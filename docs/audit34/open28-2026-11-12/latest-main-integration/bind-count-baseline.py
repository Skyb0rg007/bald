#!/usr/bin/env python3
"""Root-only binding of the already completed exact122 count build; never builds/runs."""
from pathlib import Path
import datetime,hashlib,json,subprocess
r=Path(__file__).resolve().parent
read=lambda p:json.loads(Path(p).read_text());sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
source='122028b7de7abb9bb09ce0222cadffd3afc1dafb';facts_path=Path('/tmp/main122-count-build-receipt.json');facts=read(facts_path)
assert facts['source']==source and facts['all_firstparty_source_prefixes_verified']
assert read(r/'performance-plan.json')['frozen'] is False
receipt=read(r/'baseline-build-receipt.json');assert receipt['baseline_ready'] is False
catalog=read(r/'baseline-source-manifest.json');files=catalog['full_production_file_sha256'];assert files==facts['production_file_sha256']
work=Path('/dev/shm/open28-baseline-source122');assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=work,text=True).strip()==source
assert all(sha(work/name)==digest for name,digest in files.items())
assert not subprocess.check_output(['git','status','--porcelain'],cwd=work,text=True).strip()
assert sha(facts['binary'])==facts['binary_sha256']=='525c62b3f3cfa8502fc1ddba197d98b91d7edc0402aa3bfde82fc788aceb7a1f'
binary=Path(facts['binary']);assert binary.stat().st_nlink==1 and binary.stat().st_mode&0o111
assert sha('/tmp/main122-count-build.jsonl')==facts['build_jsonl_sha256'] and sha('/tmp/main122-count-build.log')==facts['build_log_sha256']
rows=[json.loads(line) for line in Path('/tmp/main122-count-build.jsonl').read_text().splitlines() if line.startswith('{')]
assert [x['success'] for x in rows if x.get('reason')=='build-finished']==[True]
first=[x for x in rows if x.get('reason')=='compiler-artifact' and x.get('package_id','').startswith('path+file://')]
assert first and all(x['manifest_path'].startswith('/tmp/open46-debug-build/') for x in first)
cli=[x for x in first if x.get('executable') and x['target']['name']=='bald' and not x['profile']['test']]
assert len(cli)==1 and not cli[0]['fresh'] and cli[0]['profile']['opt_level']=='3' and cli[0]['profile']['debuginfo']==0
receipt.update(baseline_ready=True,status='Actual completed optimized122 count build bound to separate immutable122 production tree/private CLI; fresh performance preflights still required',baseline_binary_bytes=binary.stat().st_size,baseline_worktree_production_clean=True,baseline_build_producer_source_verified_at_binding=source,baseline_build_producer_production_file_count=len(files),baseline_source_catalog_sha256=sha(r/'baseline-source-manifest.json'),baseline_build_producer_source_catalog_sha256=sha(r/'baseline-source-manifest.json'),baseline_build_producer_reuse_policy='Historical fixed producer prefix and build JSON verified. Ongoing source guards use separate immutable122 worktree, not the reused candidate producer.',build_command=['cargo','test','-p','bald','--profile','ci-test','--no-run','--message-format=json','--test','audit44_coffharness','--test','audit44_gnuharness','--test','audit44_incrharness','--test','audit44_machoharness','--test','audit45_coffharness','--test','audit45_machoharness','--test','audit45_wasmharness'],build_log='/tmp/main122-count-build.log',build_log_sha256=facts['build_log_sha256'],root_build_facts=dict(path=str(facts_path),sha256=sha(facts_path)),actual_cli_artifact=cli[0],first_party_artifact_rows=len(first),all_firstparty_source_prefixes_verified=True,recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
(r/'baseline-build-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');print('Actual122 optimized baseline bound; no tests or counters run.')
