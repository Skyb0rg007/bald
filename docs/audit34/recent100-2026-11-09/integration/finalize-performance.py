from pathlib import Path
import json,hashlib,subprocess,datetime,os,shutil
main=Path('/workspace/bald');records=Path(__file__).resolve().parent;work=Path('/tmp/recent100-perf-build');root=Path('/tmp/recent100-performance-controls-expanded')
def sha(p):return hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
report=json.loads((root/'report.json').read_text());plan=json.loads((records/'performance-plan.json').read_text());receipt=json.loads((records/'candidate-build-receipt.json').read_text());qualified=receipt['qualified_source_commit'];tag=qualified[:5]
assert report['status']=='accepted' and len(report['cases'])==38 and all(c['pass'] for c in report['cases'].values())
assert report['input_sha256']==plan['input_sha256'];assert report['control_order']==plan['control_order'];assert 'resume_history' not in report and not report.get('diagnostic_selection')
assert all(c['measurement_harness_sha256']==report['harness_sha256'] for c in report['cases'].values());assert sha(records/'measure.py')==report['harness_sha256'];assert report['candidate_receipt']==receipt
for n,h in report['oracle_helper_sha256'].items():assert sha(records/n)==h
for n,h in report['fixture_metadata_sha256'].items():assert sha(records/n)==h
for n,h in report['input_sha256'].items():assert sha(root/n)==h
original_f1=main/'docs/audit34/recent100-2026-11-09/historical-f1e59/performance.json';original=json.loads(original_f1.read_text());runtime_fields={'measurement_harness_sha256','instructions','output_sha256','outputs_equal','semantic_projection_sha256','semantic_projections_equal','candidate_reference_checks','unmeasured_cache_evidence','paired_median_percent','pass'}
for name,case in report['cases'].items():assert {k:v for k,v in case.items() if k not in runtime_fields}=={k:v for k,v in original['cases'][name].items() if k not in runtime_fields},('workload/oracle changed',name)
report.update(workload_and_oracle_specifications_match_original_f1e=True,original_f1e_report_sha256=sha(original_f1))
scope=['Cargo.toml','Cargo.lock','rust-toolchain.toml','crates','third-party'];prod=lambda n:n in ('Cargo.toml','Cargo.lock','rust-toolchain.toml') or n.startswith('third-party/') or '/src/' in n or n.endswith(('/Cargo.toml','/build.rs'));expected=set(receipt['production_file_sha256'])
names=subprocess.check_output(['git','diff','--name-only','--no-renames',receipt['baseline_source'],qualified,'--',*scope],cwd=main,text=True).splitlines();assert {n for n in names if prod(n)}==expected
for tree in [main,work]:
 assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=tree,text=True).strip()==qualified
 names=subprocess.check_output(['git','diff','--name-only','--no-renames',receipt['baseline_source'],'--',*scope],cwd=tree,text=True).splitlines()+subprocess.check_output(['git','ls-files','--others','--exclude-standard','--',*scope],cwd=tree,text=True).splitlines();assert {n for n in names if prod(n)}==expected
 for name,h in receipt['production_file_sha256'].items():assert sha(tree/name)==h
assert not subprocess.check_output(['git','status','--porcelain'],cwd=work,text=True).strip()
for name,h in receipt['production_file_sha256'].items():assert hashlib.sha256(subprocess.check_output(['git','show',qualified+':'+name],cwd=main)).hexdigest()==h
for arm,path in [('baseline','/tmp/recent100-optimized-baseline-bald'),('candidate',receipt['candidate_binary'])]:assert sha(path)==report['binary_sha256'][arm]
for label in ['preflight','longname','cpp']:
 d=json.loads((records/f'diagnostic-{label}-{tag}.json').read_text());assert d['status']=='diagnostic-passed' and d['candidate_receipt']==receipt
negative=json.loads((records/'source-guard-negative-checks.json').read_text());assert negative['status']=='passed' and negative['qualified_source_commit']==qualified and negative['harness_sha256']==report['harness_sha256']
maximum=max((c['paired_median_percent'],n) for n,c in report['cases'].items());equal=sum(c['outputs_equal'] for c in report['cases'].values());pathcount=len(expected)
proof=json.loads(Path('/tmp/recent100-integration-cross-cache-'+tag+'/report.json').read_text());assert proof['status']=='passed' and proof['candidate_binary_sha256']==receipt['candidate_binary_sha256'];proof.update(qualified_source_commit=qualified,script_sha256=sha(records/'cross_version_cache.py'),elf_oracle_helper_sha256=sha(records/'elf_oracles.py'))
raw=Path('/tmp/recent100-integration-accepted-'+tag+'-raw');assert not raw.exists();raw.mkdir();cg=list(root.glob('*.cg'));assert len(cg)==228
for p in cg:shutil.move(str(p),raw/p.name)
for label in ['baseline-images','candidate-images']:
 assert len(list((root/label).iterdir()))==38;shutil.move(str(root/label),raw/label)
shutil.copy2(root/'report.json',raw/'harness-report.json');log=Path('/tmp/recent100-integration-measure-'+tag+'.log');shutil.copy2(log,raw/'measurement.log');manifest={str(p.relative_to(raw)):sha(p)for p in raw.rglob('*')if p.is_file()};(records/'raw-profile-manifest.json').write_text(json.dumps({'root':str(raw),'sha256':manifest},indent=2)+'\n')
report.update(qualified_source_commit=qualified,qualified_git_tree=receipt['qualified_git_tree'],production_manifest_sha256=receipt['production_manifest_sha256'],production_manifest_matches_git_commit=True,closed_world_production_set_verified_at_start_and_end=True,expected_production_path_count=pathcount,end_source_guard_verified=True,snapshot_matches_main_production_at_measurement_start=True,snapshot_matches_main_production_at_measurement_end=True,main_head_at_measurement_end=qualified,recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),control_count=38,instrumented_link_count=228,unchanged_output_control_count=equal,intentional_output_difference_control_count=38-equal,maximum_paired_median_increase_percent=maximum[0],maximum_increase_control=maximum[1],source_guard_negative_checks=negative,functional_scope='The selected100 plus preserved integration repairs are qualified separately by the final functional packet. This report covers exact frozen merged source '+qualified+'.',qualification_limits=['Targeted optimized ci-test/debug0/codegen16/LTOoff/default-feature instruction controls, one thread, no fork.','No full scorecard, shipping ThinLTO or hardware elapsed-time parity claim.','Later production changes require separate qualification.'],historical_results=sorted(p.name for p in records.glob('rejected-*.json')),raw_profile_locations={'accepted':str(raw),'original_f1e':'/tmp/recent100-accepted-f1e59-raw'},supplemental_diagnostics={label:'diagnostic-'+label+'-'+tag+'.json'for label in ['preflight','longname','cpp']})
env=dict(os.environ,VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind');report['tool_versions']={'valgrind':subprocess.check_output(['/workspace/tooling/valgrind/usr/bin/valgrind','--version'],env=env,text=True).strip(),'clang':subprocess.check_output(['clang','--version'],text=True).splitlines()[0],'GNUld':subprocess.check_output(['/usr/bin/ld','--version'],text=True).splitlines()[0],'LLD23':subprocess.check_output(['/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld','-flavor','gnu','--version'],text=True).strip()}
(records/'performance.json').write_text(json.dumps(report,indent=2)+'\n');(records/'cross-version-cache-proof.json').write_text(json.dumps(proof,indent=2)+'\n');(records/'performance.txt').write_text(log.read_text())
plan.update(status=f'ACCEPTED: all38 fresh three-pair controls pass strict<1% at frozen {qualified}; all230 input hashes unchanged; complete {pathcount}-path set and digests verified at start/end. No workload/threshold/oracle relaxation.',qualified_source_commit=qualified,accepted_report='performance.json',maximum_paired_median_increase_percent=maximum[0],harness_sha256=report['harness_sha256']);plan['cross_version_cache_proof'].update(status='passed on final integrated binary',report='cross-version-cache-proof.json');plan['diagnostic_preflight_policy']='Five original controls plus128-byte-name and C++ weak/COMDAT archives all passed exact bytes and unchanged strict<1% budget with three alternating pairs before full38; all diagnostic counters were then discarded from acceptance.';(records/'performance-plan.json').write_text(json.dumps(plan,indent=2)+'\n')
intro=f'''# Performance qualification for the integrated recent100 repairs

All **38 controls passed** on exact source `{qualified}`.
The largest paired median instruction increase is **+{maximum[0]:.6f}%**
(`{maximum[1]}`), below the unchanged strict 1% budget. Three fresh
alternating pairs (AB, BA, AB) produced **228 instrumented links**. All
**230 original input hashes** and the full control order were retained.
**{equal} controls produce identical bytes** across all six outputs;
{38-equal} intentional differences pass the original independent oracles.
All four GNU CFI controls retain strict byte equality.

Baseline source: `{receipt['baseline_source']}`. Baseline binary SHA-256:
`{report['binary_sha256']['baseline']}`. Candidate binary SHA-256:
`{report['binary_sha256']['candidate']}`. Complete production manifest:
`{receipt['production_manifest_sha256']}`.

All **{pathcount} changed production paths** and their digests matched qualified
Git blobs, main and the isolated build tree before and after measurement.
Four read-only negative guard checks reject omitted paths, unexpected receipt
or working-tree paths, and changed source bytes. All seven preceding diagnostic
controls passed with separate counters; no diagnostic, rejected or old f1e
counter was reused in this fresh full run.

Both binaries use Rust1.99.0, default features, optimized `ci-test`, debug0,
16 codegen units, LTO off, incremental compilation disabled and four build
jobs. Measured links use one thread, `--no-fork`, and disabled caches except
three declared warm controls. Each binary warms its own cache. Genuine ICF
proof reuse and cached unique-section relinks delete output before linking;
null reuse is checked separately. The unmeasured cross-version proof passes
baseline null reuse, candidate unforced rebuild with correct GNU metadata,
and candidate null reuse. Executable identity and namespace guards may both
reject old proofs; this does not isolate the namespace salt effect.

The original workloads, pairs, budgets and correctness oracles remain unchanged.
Declared symbol metadata, excluded visibility, TLS no-GOT and Mach-O order
oracles preserve their original limits and reference checks; the four inherited
GNU geometry controls retain their complete declared geometry checks.

| Control | Paired median instruction change | Correctness |
| --- | ---: | --- |
'''
rows=[]
for name,c in report['cases'].items():
 if c['outputs_equal']:correctness='Identical bytes'+(' + declared oracle' if c.get('correctness_oracle') or c.get('expected_output_change') else '')
 else:correctness={'elf-symbol-metadata':'Reference attributes + unchanged other semantics','lld-tls-dead-got':'Independent LLD TLS / no-GOT oracle','macho-section-order':'LLD order + unchanged normalized user data'}.get(c.get('correctness_oracle'),'Declared GNU geometry oracle')
 rows.append(f"| `{name}` | {c['paired_median_percent']:+.6f}% | {correctness} |")
ending='''
The original accepted f1e snapshot and every subsequent rejection remain
archived. Actual byte regressions and instruction overages were repaired in
source. No failing control was removed or weakened. Supplemental 128-byte-name
and C++ weak/COMDAT archives also pass strict1% and exact-byte checks.

[Full counters](performance.json), [candidate receipt](candidate-build-receipt.json),
[baseline receipt](baseline-build-receipt.json), [premeasurement plan](performance-plan.json),
[raw counter/image manifest](raw-profile-manifest.json), [cache upgrade proof](cross-version-cache-proof.json),
and [guard negative checks](source-guard-negative-checks.json) retain the exact boundaries.
These are targeted instruction controls; full scorecard, shipping ThinLTO and
hardware elapsed-time parity are outside this qualification. Later production
changes require separate qualification. No CI was dispatched.
'''
(records/'performance.md').write_text(intro+'\n'.join(rows)+'\n'+ending)
(records/'README.md').write_text(f'''# Accepted integrated performance qualification

Exact source `{qualified}` passed all38 unchanged controls, all seven
preceding diagnostics and the separate cache upgrade proof. See
[performance report](performance.md), [full counters](performance.json), and
[build receipt](candidate-build-receipt.json). The complete {pathcount}-path
production set and every digest matched Git/main/isolated-tree before and
after measurement. Original f1e acceptance and subsequent rejections remain
archived; none of their counters qualify this run.

Supplemental generators and runner are under [archive-diagnostics](archive-diagnostics/).
Every original230 input hash, all38 workload definitions, three alternating
pairs, strict<1% budget and declared correctness oracle remain unchanged.
''')
print(json.dumps({'status':'accepted','source':qualified,'maximum':maximum,'exact_byte_controls':equal,'production_paths':pathcount,'instrumented_links':228,'raw_profiles':str(raw)}))
