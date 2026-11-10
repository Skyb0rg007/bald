#!/usr/bin/env python3
"""Publish the accepted receipts and update only this batch's finding statuses."""
from pathlib import Path
import hashlib
import json
import re
import shutil

records = Path(__file__).resolve().parent
audit = records.parent
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
performance = json.loads((records / 'performance-results.json').read_text())
assert performance['status'] == 'accepted' and performance['workload_count'] == 43
assert performance['byte_identical_workloads'] == 43 and performance['all_correctness_oracles_passed']
candidate = json.loads((records / 'candidate-build-receipt.json').read_text())
assert performance['qualified_source_commit'] == candidate['qualified_source_commit']
scope = json.loads((records / 'scope.json').read_text())
assert len(scope['findings']) == 13
gates = {}
for profile in ['debug', 'optimized']:
    path = Path('/tmp/round14-qualified-' + profile)
    gate = json.loads((path / 'qualification.json').read_text())
    assert gate['status'] == 'passed' and gate['primary_passed'] == 13 and gate['preservation_passed'] == 315
    assert gate['no_skips'] and sha(gate['binary']) == gate['binary_sha256']
    destination = records / ('final-' + profile)
    destination.mkdir(exist_ok=False)
    for name in ['qualification.json', 'primary/summary.json', 'primary/results.json', 'preservation/summary.json', 'preservation/results.json', 'ifunc/checked-summary.json', 'sparc/report.json', 'bss/results.json']:
        copy = destination / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path / name, copy)
    gates[profile] = gate
package_log = Path('/tmp/round14-final-package-tests2.log')
text = package_log.read_text()
assert 'test result: FAILED' not in text
counts = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored', text)
assert sum(int(row[0]) for row in counts) == 193 and all(row[1:] == ('0', '0') for row in counts)
cache = json.loads(Path('/tmp/round14-cache-upgrade-final/report.json').read_text())
assert cache['status'] == 'passed'
assert [phase['exit_status'] for phase in cache['phases']] == [0, 1, 1, 0, 0]
assert [phase['null_link_reported'] for phase in cache['phases']] == [False, False, True, False, True]
shutil.copy2('/tmp/round14-cache-upgrade-final/report.json', records / 'cache-upgrade-final.json')
summary = dict(status='accepted', selected_findings=[f['id'] for f in scope['findings']], selected_count=13,
               original_scope_source=scope['source'], performance_baseline_source=performance['baseline_source'],
               qualified_source_commit=candidate['qualified_source_commit'], primary_passed_per_profile=13,
               preservation_passed_per_profile=315, preservation_known_failures=gates['optimized']['preservation_known_failures'],
               package_tests_passed=193, package_test_log_sha256=sha(package_log), no_skipped_tests=True,
               performance_controls_passed=43, byte_identical_controls=43, strict_instruction_budget_percent=1.0,
               maximum_instruction_delta_percent=performance['maximum_increase']['paired_median_percent'],
               maximum_instruction_delta_control=performance['maximum_increase']['name'], cache_upgrade_passed=True,
               candidate_binary_sha256=candidate['candidate_binary_sha256'], full_production_inputs=performance['full_candidate_production_path_count'],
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
worst = performance['maximum_increase']
readme = f'''# Round 14: thirteen confirmed findings repaired

All 13 findings selected from `80b81388053ac3400d449b1bb4c4852a826bd4fb` are fixed. They also all failed on the fresh upstream baseline `{performance['baseline_source']}`. The qualified repair source is `{candidate['qualified_source_commit']}`, including the intervening upstream optimizations and the module move needed to keep every first-party crate within its 1,000-line limit. Ten distinct specialist agents contributed; root integrated and qualified their changes.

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

Both debug and optimized executables pass all 13 primary regressions and 315 of 318 preservation methods, with no skips. The same three pre-existing `ifunc_order` assertions remain explicitly recorded. All 193 focused package tests pass. ARM GD/IE, LoongArch weak/marker, PPC32 small/large PIC and SPARC resolver/RELRO runtime comparisons, native/script aliases, dependency calls, preloads and 36 GNU BSS comparisons are preserved in the final qualification receipts. The primary and preservation packets contain 331 distinct methods per profile.

All 43 frozen performance controls pass three AB/BA/AB instruction-count pairs with byte-identical outputs and their independent correctness oracles. The largest paired median increase is **{worst['paired_median_percent']:+.6f}%** (`{worst['name']}`), below the strict +1% budget. Full source guards cover {performance['full_candidate_production_path_count']} production inputs and the exact {performance['production_delta_path_count']}-path repair delta. Instrumentation covers the parent process; the isolated LLVMgold worker is outside these counters, so this does not establish whole-worker or elapsed-time parity. Raw counters, logs, helper snapshots, warm caches and the cache-upgrade proof are losslessly archived with per-member SHA256/size verification in `accepted-cdcf60b3/`.

The independent cache seed fails on upstream, including a proven old null reuse. The repaired executable rejects that stale result, rebuilds correctly and then proves corrected null reuse: phase exits `[0,1,1,0,0]`, reuse `[false,false,true,false,true]`. Every retained cache snapshot is verified.

Scope limits remain explicit: FIXREGRESS11-03 was already passing before this batch and was excluded from the 13; new round-15 audit findings merged from upstream are outside this selection. Four pre-existing eager SPARC BEFORE-.plt structural neighbors and three baseline-proven default-visibility SPARC preload differences remain unchanged. The IFUNC checker pins their exact outcomes to fresh identical-input replays on both baselines; the original stricter rejection is retained. PPC32 GNU and candidate both ignore `-z pack-relative-relocs`, so those controls establish exact resolver records and non-overlap, not execution of a packed PPC path.

Historical baselines, interim/rejected attempts, the temporary process-capacity failure and its recovery remain recorded. No CI workflow was dispatched. `validation-summary.json`, the final build receipts, `performance-results.json`, `final-debug/`, `final-optimized/` and the raw archive manifests provide the acceptance evidence. `verify-publication.py` checks that the published production files equal the qualified build inputs.
'''
(records / 'README.md').write_text(readme)
print(json.dumps(summary, indent=2))
