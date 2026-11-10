#!/usr/bin/env python3
"""Publish the accepted receipts and update only this batch's finding statuses."""
from pathlib import Path
import argparse
import hashlib
import json
import re
import shutil

records = Path(__file__).resolve().parent
audit = records.parent
parser = argparse.ArgumentParser()
parser.add_argument('--tag', default='final5')
parser.add_argument('--debug-root', type=Path)
parser.add_argument('--optimized-root', type=Path)
args = parser.parse_args()
assert args.tag and all(c.isalnum() or c == '-' for c in args.tag)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
performance = json.loads((records / 'performance-results.json').read_text())
assert performance['status'] == 'accepted' and performance['workload_count'] == 43
assert performance['byte_identical_workloads'] == 43 and performance['all_correctness_oracles_passed']
candidate = json.loads((records / 'candidate-build-receipt.json').read_text())
assert performance['qualified_source_commit'] == candidate['qualified_source_commit']
published_checkpoint = 'eb667045e93d67c5d86cb79a679f0593355e519a'
assert candidate['qualified_source_commit'] == published_checkpoint
assert candidate['candidate_build_status'] == 'ready'
assert performance['binary_sha256']['candidate'] == candidate['candidate_binary_sha256']
scope = json.loads((records / 'scope.json').read_text())
assert len(scope['findings']) == 13
selected_ids = {finding['id'] for finding in scope['findings']}
assert len(selected_ids) == 13
# Historical failures remain evidence even if a later upstream commit repairs
# part of the original selection before the final merged qualification.
for label in ['baseline-debug', 'baseline-optimized']:
    original = json.loads((records / label / 'results.json').read_text())
    assert len(original) == 13 and {row['id'] for row in original} == selected_ids
    assert all(row['status'] == 'failed' and not row['explicit_skip_notices'] for row in original)
upstream_failures = json.loads((records / 'baseline-e155-selected/results.json').read_text())
assert len(upstream_failures) == 13 and {row['id'] for row in upstream_failures} == selected_ids
assert all(row['status'] == 'failed' and not row['explicit_skip_notices'] for row in upstream_failures)
measured_baseline = json.loads((records / 'baseline-7fb-selected/results.json').read_text())
assert len(measured_baseline) == 13 and {row['id'] for row in measured_baseline} == selected_ids
assert all(row['status'] in {'failed', 'passed'} and not row['explicit_skip_notices'] for row in measured_baseline)
measured_failed_ids = sorted(row['id'] for row in measured_baseline if row['status'] == 'failed')
measured_upstream_fixed_ids = sorted(row['id'] for row in measured_baseline if row['status'] == 'passed')
assert performance['baseline_source'] == '7fb2679b26b4f2acdfa9a5549607999526a95ba1'
upstream_original_path = records / 'upstream-merge-preservation-plan.json'
upstream_original = json.loads(upstream_original_path.read_text())
upstream_required = json.loads((records / 'upstream-required-preservation-plan.json').read_text())
assert upstream_required['source_plan_sha256'] == sha(upstream_original_path)
method_key = lambda row: (row['suite'], row['method'])
required_keys = {method_key(row) for row in upstream_required['methods']}
optional_keys = {method_key(row) for row in upstream_required['optional_environment_blocked_methods']}
original_keys = {method_key(row) for row in upstream_original['methods']}
assert upstream_required['required_count'] == len(required_keys) == 22
assert upstream_required['optional_environment_blocked_count'] == len(optional_keys) == 8
assert not required_keys & optional_keys and required_keys | optional_keys == original_keys
assert all(row['suite'] == 'sh4' for row in upstream_required['optional_environment_blocked_methods'])
assert not optional_keys & {(finding['suite'], method) for finding in scope['findings'] for method in finding['methods']}
upstream_primary = upstream_original['round15_findings']
assert len(upstream_primary) == 11 and len({row['id'] for row in upstream_primary}) == 11
assert {method_key(row) for row in upstream_primary}.issubset(required_keys)
sdk_blocker_path = records / 'sh4-sdk-runtime-blocker/sdk-receipt.json'
sdk_blocker = json.loads(sdk_blocker_path.read_text())
assert sdk_blocker['status'].startswith('BLOCKED')
assert sdk_blocker['package_index_release_checksum_verified'] and sdk_blocker['release_signature_check']['returncode'] == 0
assert any(row['mode'] == 'static' and row['exit'] == 124 for row in sdk_blocker['runtime_probe_rows'])
followup_plan_path = records / 'latest-upstream-followup-plan.json'
followup_plan = json.loads(followup_plan_path.read_text())
followup_keys = {method_key(row) for row in followup_plan['methods']}
assert len(followup_plan['methods']) == len(followup_keys) == 5
assert {row['suite'] for row in followup_plan['methods']} == {'audit34_relroall', 'audit34_lldinsert'}
previous_comparisons = []
for folder in ['accepted-cdcf60b3', 'accepted-5bc47561', 'accepted-c1472a6e']:
    previous_path = records / folder / 'performance-results.json'
    previous = json.loads(previous_path.read_text())
    assert previous['status'] == 'accepted' and previous['workload_count'] == 43
    assert previous['byte_identical_workloads'] == 43 and previous['all_correctness_oracles_passed']
    previous_comparisons.append(dict(directory=folder, qualified_source_commit=previous['qualified_source_commit'],
                                     baseline_source=previous['baseline_source'], report_sha256=sha(previous_path),
                                     maximum_instruction_delta_percent=previous['maximum_increase']['paired_median_percent']))
gates = {}
gate_paths = {}
merge_paths = {}
merge_receipts = {}
followup_paths = {}
followup_receipts = {}
packet_unique_counts = {}
known = {'ifunc_binding_aliases_and_slot_order', 'lld_raw_symbol_insertion_order', 'lld_selected_archive_members_insert_undefined_names_at_load_time'}
for profile in ['debug', 'optimized']:
    override = args.debug_root if profile == 'debug' else args.optimized_root
    path = (override if override is not None else Path('/tmp/round14-qualified-' + args.tag + '-' + profile)).resolve(strict=True)
    gate = json.loads((path / 'qualification.json').read_text())
    assert gate['status'] == 'passed' and gate['primary_passed'] == 13 and gate['preservation_passed'] == 315
    assert gate['no_skips'] and sha(gate['binary']) == gate['binary_sha256']
    assert gate['profile'] == profile and gate['tag'] == args.tag
    assert gate['preservation_known_failures'] == sorted(known)
    primary_rows = json.loads((path / 'primary/results.json').read_text())
    assert len(primary_rows) == 13 and {row['id'] for row in primary_rows} == selected_ids
    assert all(row['status'] == 'passed' and not row['explicit_skip_notices'] for row in primary_rows)
    preservation = json.loads((path / 'preservation/results.json').read_text())
    assert len(preservation) == 318 and sum(row['status'] == 'passed' for row in preservation) == 315
    assert {(row['suite'], row['method'], row['status']) for row in preservation if row['status'] != 'passed'} == {('ifunc_order', method, 'failed') for method in known}
    assert all(not row['explicit_skip_notices'] for row in preservation)
    assert gate['upstream_merge_regressions_passed'] == 22
    assert gate['upstream_optional_sdk_blocked_methods'] == 8
    optional_reason = gate['upstream_optional_blocker']
    assert isinstance(optional_reason, str) and 'gnu' in optional_reason.lower() and 'qemu' in optional_reason.lower()
    merge_path = Path(gate.get('upstream_merge_results_directory', 'upstream-merge'))
    if not merge_path.is_absolute():
        merge_path = path / merge_path
    merge_path = merge_path.resolve(strict=True)
    assert merge_path.is_dir() and merge_path.is_relative_to(path.resolve())
    merge_rows = json.loads((merge_path / 'results.json').read_text())
    merge_summary = json.loads((merge_path / 'summary.json').read_text())
    assert len(merge_rows) == 22 and {method_key(row) for row in merge_rows} == required_keys
    assert all(row['status'] == 'passed' and not row['explicit_skip_notices'] for row in merge_rows)
    assert {method_key(row) for row in upstream_primary}.issubset({method_key(row) for row in merge_rows})
    assert merge_summary['cases'] == merge_rows and merge_summary['binary_sha256'] == gate['binary_sha256']
    assert merge_summary['binary_and_artifact_guards']
    for field, filename in [('upstream_merge_results_sha256', 'results.json'), ('upstream_merge_summary_sha256', 'summary.json')]:
        if field in gate:
            assert sha(merge_path / filename) == gate[field]
    merge_paths[profile] = merge_path
    merge_receipts[profile] = dict(source_directory=str(merge_path), results_sha256=sha(merge_path / 'results.json'),
                                   summary_sha256=sha(merge_path / 'summary.json'), required_passed=22, required_skipped=0,
                                   upstream_primary_ids=[row['id'] for row in upstream_primary],
                                   optional_environment_blocked=8, optional_blocker=optional_reason,
                                   optional_blocker_receipt='sh4-sdk-runtime-blocker/sdk-receipt.json',
                                   optional_blocker_receipt_sha256=sha(sdk_blocker_path))
    assert gate['latest_upstream_followup_passed'] == 5
    followup_path = Path(gate.get('latest_upstream_followup_results_directory', 'latest-upstream-followup'))
    if not followup_path.is_absolute():
        followup_path = path / followup_path
    followup_path = followup_path.resolve(strict=True)
    assert followup_path.is_dir() and followup_path.is_relative_to(path.resolve())
    followup_rows = json.loads((followup_path / 'results.json').read_text())
    followup_summary = json.loads((followup_path / 'summary.json').read_text())
    assert len(followup_rows) == 5 and {method_key(row) for row in followup_rows} == followup_keys
    assert all(row['status'] == 'passed' and not row['explicit_skip_notices'] for row in followup_rows)
    assert followup_summary['cases'] == followup_rows and followup_summary['binary_sha256'] == gate['binary_sha256']
    assert followup_summary['binary_and_artifact_guards']
    for field, filename in [('latest_upstream_followup_results_sha256', 'results.json'), ('latest_upstream_followup_summary_sha256', 'summary.json')]:
        if field in gate:
            assert sha(followup_path / filename) == gate[field]
    followup_paths[profile] = followup_path
    followup_receipts[profile] = dict(source_directory=str(followup_path), results_sha256=sha(followup_path / 'results.json'),
                                      summary_sha256=sha(followup_path / 'summary.json'), passed=5, skipped=0,
                                      method_plan_sha256=sha(followup_plan_path),
                                      methods=[dict(suite=row['suite'], method=row['method']) for row in followup_rows])
    packet_unique_counts[profile] = len({(row['suite'], row['method']) for row in primary_rows + preservation + merge_rows + followup_rows})
    gates[profile] = gate
    gate_paths[profile] = path
assert gates['optimized']['binary_sha256'] == candidate['candidate_binary_sha256']
assert len(set(packet_unique_counts.values())) == 1
packet_unique_count = packet_unique_counts['optimized']
package_log = Path('/tmp/round14-' + args.tag + '-package-tests.log')
text = package_log.read_text()
assert 'test result: FAILED' not in text
counts = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored', text)
package_count = sum(int(row[0]) for row in counts)
assert package_count >= 194 and all(row[1:] == ('0', '0') for row in counts)
cache_path = Path('/tmp/round14-cache-upgrade-' + args.tag + '/report.json')
cache = json.loads(cache_path.read_text())
assert cache['status'] == 'passed'
assert [phase['exit_status'] for phase in cache['phases']] == [0, 1, 1, 0, 0]
assert [phase['null_link_reported'] for phase in cache['phases']] == [False, False, True, False, True]
assert all(cache['phases'][index]['binary_sha256'] == candidate['candidate_binary_sha256'] for index in [0, 3, 4])
# Validate every acceptance input before creating the published final folders.
assert all(not (records / ('final-' + profile)).exists() for profile in gates)
for profile, path in gate_paths.items():
    destination = records / ('final-' + profile)
    destination.mkdir(exist_ok=False)
    for name in ['qualification.json', 'primary/summary.json', 'primary/results.json', 'preservation/summary.json', 'preservation/results.json', 'ifunc/checked-summary.json', 'sparc/report.json', 'bss/results.json']:
        copy = destination / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path / name, copy)
    for name in ['summary.json', 'results.json']:
        copy = destination / 'upstream-merge' / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(merge_paths[profile] / name, copy)
    for name in ['summary.json', 'results.json']:
        copy = destination / 'latest-upstream-followup' / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(followup_paths[profile] / name, copy)
shutil.copy2(cache_path, records / 'cache-upgrade-final.json')
summary = dict(status='accepted', selected_findings=[f['id'] for f in scope['findings']], selected_count=13,
               published_checkpoint=published_checkpoint,
               repair_attribution='Original13 outcomes resolved in the published checkpoint through combined batch and concurrent upstream repairs; no exclusive repair credit claimed.',
               original_scope_source=scope['source'], performance_baseline_source=performance['baseline_source'],
               performance_baseline_policy='Fixed measured7fb checkpoint, retained across the final upstream integration; not the latest upstream tip.',
               historical_all_failed_baselines=['80b81388053ac3400d449b1bb4c4852a826bd4fb', 'e155fa2f41cf1150cb80ed3affd0683164915f9e'],
               measured_baseline_failed_ids=measured_failed_ids, measured_baseline_upstream_already_fixed_ids=measured_upstream_fixed_ids,
               qualified_source_commit=candidate['qualified_source_commit'], primary_passed_per_profile=13,
               qualification_input_roots={profile: str(path) for profile, path in gate_paths.items()},
               preservation_passed_per_profile=315, preservation_known_failures=gates['optimized']['preservation_known_failures'],
               upstream_merge_regressions_passed_per_profile=22, upstream_primary_ids_preserved=[row['id'] for row in upstream_primary],
               upstream_optional_environment_blocked_methods=8, upstream_optional_environment_blocked_details=upstream_required['optional_environment_blocked_methods'],
               distinct_required_packet_methods_per_profile=packet_unique_count,
               upstream_merge_receipts=merge_receipts, latest_upstream_followup_passed_per_profile=5,
               latest_upstream_followup_receipts=followup_receipts,
               package_tests_passed=package_count, package_test_log_sha256=sha(package_log), no_skipped_required_tests=True,
               no_skips_scope='Original13 primary,318 preservation,22 required upstream-merge methods,five positive latest-upstream followups and focused packages; excludes eight explicitly environment-blocked optional SH4 glibc methods.',
               performance_controls_passed=43, byte_identical_controls=43, strict_instruction_budget_percent=1.0,
               maximum_instruction_delta_percent=performance['maximum_increase']['paired_median_percent'],
               maximum_instruction_delta_control=performance['maximum_increase']['name'], cache_upgrade_passed=True,
               candidate_binary_sha256=candidate['candidate_binary_sha256'], full_production_inputs=performance['full_candidate_production_path_count'],
               previous_accepted_comparisons=previous_comparisons,
               test_subject_path_correction=dict(commit='b189e95732e42eba0413a76a92f6f79b5b16bd30',
                                                 path='crates/bald/tests/elf_merge_gc_prescan.rs',
                                                 correction='Use bald_test_support_base::bald_executable() for the runtime-selected immutable CLI.',
                                                 selected_test_roots_audited=69, source_assertions_changed=False,
                                                 parent_verified_production_inputs_unchanged=True, parent_verified_cli_bytes_unchanged=True),
               unqualified_initial_final4_attempts=[dict(profile='debug', root='/tmp/round14-qualified-final4-debug',
                                                        reason='Large PPC test signaled SIGBUS while the filesystem was nearly full; preserved without acceptance.'),
                                                    dict(profile='optimized', root='/tmp/round14-qualified-final4-optimized',
                                                         reason='Merge-GC test selected its compile-time generated CLI path after that generated artifact was cleaned up; preserved without acceptance.')],
               collaborators=['r14_resources_perf', 'r14_insert_alignment', 'r14_overwrite', 'r14_lld_segments', 'r14_tls_binding',
                              'r14_relocation_records', 'r14_loong_weak', 'r14_weak_bss', 'r14_ifunc_binding', 'r14_sparc_relro'])
(records / 'validation-summary.json').write_text(json.dumps(summary, indent=2) + '\n')
for finding in scope['findings']:
    family = finding['id'][4:].rsplit('-', 1)[0]
    path = audit / (family + '.md')
    lines = path.read_text().splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.startswith('| ' + finding['id'] + ' |')]
    assert len(matches) == 1, (path, finding['id'], matches)
    index = matches[0]
    cells = lines[index].rsplit('|', 2)
    assert len(cells) == 3
    lines[index] = cells[0] + '| fixed ([verification](round14-2026-11-10/README.md)) |' + cells[2]
    path.write_text(''.join(lines))
for label in ['80b', 'e155']:
    excluded = json.loads((records / ('excluded-already-fixed-' + label) / 'results.json').read_text())
    assert len(excluded) == 1 and excluded[0]['status'] == 'passed'
path = audit / 'FIXREGRESS11.md'
lines = path.read_text().splitlines(keepends=True)
indices = [i for i, line in enumerate(lines) if line.startswith('| A34-FIXREGRESS11-03 |')]
assert len(indices) == 1
index = indices[0]
cells = lines[index].rsplit('|', 2)
lines[index] = cells[0] + '| passing before this batch (80b813 and e155 baselines); excluded from the 13 ([verification](round14-2026-11-10/README.md)) |' + cells[2]
path.write_text(''.join(lines))
worst = performance['maximum_increase']
accepted_directory = 'accepted-' + candidate['qualified_source_commit'][:8]
if measured_upstream_fixed_ids:
    baseline_note = (f"All 13 failed on the original 80b813 baseline and the e155 upstream baseline. "
                     f"On the fixed measured upstream baseline `{performance['baseline_source']}`, "
                     f"{len(measured_failed_ids)} still failed and {len(measured_upstream_fixed_ids)} already passed after upstream repairs: "
                     + ', '.join('`' + identifier + '`' for identifier in measured_upstream_fixed_ids) +
                     '. Those upstream repairs are recorded separately; they are not counted as new failures on that baseline.')
else:
    baseline_note = (f"All 13 failed on the original 80b813 baseline, the e155 upstream baseline, "
                     f"and the fixed measured upstream baseline `{performance['baseline_source']}`.")
readme = f'''# Round 14: thirteen confirmed findings repaired

All 13 findings selected from `80b81388053ac3400d449b1bb4c4852a826bd4fb` are resolved in published checkpoint `{published_checkpoint}` through the combined batch and concurrent upstream repairs. {baseline_note} The performance baseline stays fixed at the measured7fb checkpoint across subsequent upstream integrations. The qualified source is `{candidate['qualified_source_commit']}`, including the intervening upstream optimizations and the module moves needed to keep every first-party crate within its 1,000-line limit. Ten distinct specialist agents contributed; root integrated and qualified the complete checkpoint. Final verification is bound to this published snapshot; later upstream changes are outside that frozen verification and are recorded separately if relevant at publication.

| Findings | Repair |
| --- | --- |
| INSERTRUN2-01 | Preserve natural input alignment when replaying LLD INSERT fragments. |
| INSERTRUN2-02/03 | Reflow geometry-changing OVERWRITE descriptions and permit their LLD INSERT combination. |
| INSERTRUN2-04 | Apply SPARC's lazy/eager GOT RELRO boundary. |
| LLDSCRIPTRUN-01/02/03 | Include terminal TLS NOBITS in PHDR memory size; avoid a LOAD split for unused PROVIDE; discard ARM unwind entries whose code was discarded. |
| TLSRULES-01/02 | Match ARM GNU local TLS binding and LoongArch undefined-weak descriptor planning to their relocation writers. |
| IFUNCRUN2-01 | Use local protected IFUNC resolver records on PPC32/SPARC while preserving resolver exports, aliases and PPC short-GOT reach. |
| MERGERUN-01 | Give retained relocations into merge-only output a real section symbol. |
| FIXREGRESS11-01/02 | Match GNU's per-target undefined-weak policy and keep inserted sections outside the BSS clearing range. |

Both debug and optimized executables pass all 13 primary regressions and 315 of 318 preservation methods, with no skips in those required packets. The same three pre-existing `ifunc_order` assertions remain explicitly recorded. All {package_count} focused package tests pass, including the added RELRO lazy-header guard. ARM GD/IE, LoongArch weak/marker, PPC32 small/large PIC and SPARC resolver/RELRO runtime comparisons, native/script aliases, dependency calls, preloads and 36 GNU BSS comparisons are preserved in the final qualification receipts. A further 22 required upstream-merge checks pass in each profile: all 11 Round15 primary finding methods, four new SH-4 instruction units, five header checks and two adjacent/duplicate controls. Five additional positive followups also pass in each profile: x86 RELRO01, LLD INSERT01/02/03 and ARM RELRO02, with exact method identities pinned by `latest-upstream-followup-plan.json`. These required packets contain {packet_unique_count} distinct methods per profile, with exact accepted results in `final-debug/upstream-merge/`, `final-optimized/upstream-merge/` and each profile's `latest-upstream-followup/` folder.

The accepted input roots are `{gate_paths['debug']}` and `{gate_paths['optimized']}`. Initial final4 attempts remain unqualified and preserved: the debug preservation run signaled SIGBUS in its large PPC case while disk space was nearly exhausted, and the optimized merge-GC case selected a removed generated CLI through its compile-time path. An audit of all69 test roots selected for that stage found the sole direct compile-time selection in `elf_merge_gc_prescan`; test-only commit `b189e95732e42eba0413a76a92f6f79b5b16bd30` changes one line to the common runtime `bald_executable()` helper. All assertions remain intact. Build-input recapture verified the same3,853 production inputs and byte-identical debug/optimized CLIs after this test-path correction. Complete fresh serial qualification packets were rerun into the accepted input roots above; the earlier partial runs were not counted as passing coverage.

The third upstream merge retains the upstream weak-symbol, GNU RELRO and SH-4 target policies together with its output-order and incremental-link changes. Integration keeps the union of those target rules and this batch's corrections, rather than replacing an upstream branch with an older policy. The extra 22 required regression methods qualify those retained behaviors on both final executables; the full source and output guards bind them to the same merged source used for the final performance comparison. The original 30-method plan and its initial nine prerequisite skips remain preserved as an unqualified attempt. The RISC-V prerequisite was resolved and that method passes in the required packet. Eight broader existing SH-4 glibc integration methods remain separately environment-blocked: even an authenticated-SDK, GNU-linked static smoke program times out under the installed QEMU setup, and dynamic/PIE probes fail too. `sh4-sdk-runtime-blocker/sdk-receipt.json` records the GNU reference outcomes, package authentication and artifact hashes. Those eight methods are outside the original13 selection and are not counted as passes; no source assertion was changed and no full SH-4 glibc runtime qualification is claimed. Published upstream-merge receipts contain the fully passing22-method rerun selected by each qualification gate, with the optional blocker recorded explicitly.

The fourth merge additionally retains upstream performance changes while preserving the x86 `.data1` RELRO marker, GNU orphan `.sdata` ordering and the repaired BSS clearing range together. The additional `audit34_relroall` followup and the existing BSS and preservation packets are retained separately. The index helper now resides in an existing records dependency and stays inline, keeping the crate-size limit after the incoming fast-small-link branch. The final43 comparison measures this complete published checkpoint against the fixed7fb baseline, including the additional upstream performance changes.

The published snapshot additionally includes incoming allocator, fat-LTO, cache, IFUNC and weak-symbol changes. Its complete production delta is measured against the same fixed7fb baseline; results are not attributed exclusively to this batch's source edits. The expanded five-method followup preserves the incoming positive script/RELRO fixes without adding still-open audit cases to the claimed repair count.

All 43 performance workloads pass three AB/BA/AB instruction-count pairs with byte-identical outputs and their independent correctness oracles. The largest paired median increase is **{worst['paired_median_percent']:+.6f}%** (`{worst['name']}`), below the strict +1% budget. Full source guards cover {performance['full_candidate_production_path_count']} production inputs and the exact {performance['production_delta_path_count']}-path repair delta. Instrumentation covers the parent process; the isolated LLVMgold worker is outside these counters, so this does not establish whole-worker or elapsed-time parity. Raw counters, logs, helper snapshots, warm caches and the cache-upgrade proof are losslessly archived with per-member SHA256/size verification in `{accepted_directory}/`. All three earlier accepted comparisons remain intact: `accepted-cdcf60b3/` passed all43 controls with a worst increase of +{previous_comparisons[0]['maximum_instruction_delta_percent']:.6f}%, `accepted-5bc47561/` passed all43 with a worst increase of +{previous_comparisons[1]['maximum_instruction_delta_percent']:.6f}%, and `accepted-c1472a6e/` passed all43 with a worst increase of +{previous_comparisons[2]['maximum_instruction_delta_percent']:.6f}%. They are historical results for their own qualified sources and baselines, rather than substitutes for this final merged comparison.

Upstream `a7f3ff84fd` removed the ICF candidate cache during this campaign. The workload, inputs, link options, output deletion, three-pair schedule, byte equality and instruction budget of the forced ICF control are unchanged. Its assertion now proves fresh folding through all512 table fixups selecting16 distinct canonical function bodies, with valid ELF file bounds and zero reported candidate reuse. This replaces the obsolete positive-cache-hit assertion; the original helper and accepted comparison are preserved in `historical-d112-cdcf/` and its raw archive.

The independent cache seed fails on upstream, including a proven old null reuse. The repaired executable rejects that stale result, rebuilds correctly and then proves corrected null reuse: phase exits `[0,1,1,0,0]`, reuse `[false,false,true,false,true]`. Every retained cache snapshot is verified.

Scope limits remain explicit: FIXREGRESS11-03 was already passing before this batch and was excluded from the 13; new round-15 audit findings merged from upstream are outside this selection. Four pre-existing eager SPARC BEFORE-.plt structural neighbors and three baseline-proven default-visibility SPARC preload differences remain unchanged. The IFUNC checker pins their exact outcomes to fresh identical-input replays on both baselines; the original stricter rejection is retained. PPC32 GNU and candidate both ignore `-z pack-relative-relocs`, so those controls establish exact resolver records and non-overlap, not execution of a packed PPC path.

Historical baselines, interim/rejected attempts, the temporary process-capacity failure and its recovery remain recorded. No CI workflow was dispatched. `validation-summary.json`, the final build receipts, `performance-results.json`, `final-debug/`, `final-optimized/` and the raw archive manifests provide the acceptance evidence. `verify-publication.py` checks that the published production files equal the qualified build inputs.
'''
(records / 'README.md').write_text(readme)
index = audit / 'README.md'
text = index.read_text()
marker = '## Round 15 — strict correctness criteria'
assert text.count(marker) == 1
note = ('The 13 still-open Round14 findings selected from `80b8138805` are now fixed in '
        f'`{candidate["qualified_source_commit"]}`; see the [repair and performance report]'
        '(round14-2026-11-10/README.md). FIXREGRESS11-03 was already passing on the '
        'original 80b813 and e155 upstream baselines and is excluded from that repair count.\n\n')
index.write_text(text.replace(marker, note + marker))
state_path = records / 'recovery-state.json'
historical_state = records / 'recovery-state-before-final-acceptance.json'
assert not historical_state.exists()
shutil.copy2(state_path, historical_state)
state = json.loads(state_path.read_text())
state.update(status='Final merged source qualified; selected13 repaired; performance43 accepted; publication checked separately by publication-guard.json',
             qualified_source_commit=candidate['qualified_source_commit'],
             final_validation_summary='validation-summary.json',
             original_recovery_state_preserved_as=historical_state.name,
             original_recovery_state_sha256=sha(historical_state))
state_path.write_text(json.dumps(state, indent=2) + '\n')
print(json.dumps(summary, indent=2))
