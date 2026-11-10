# Prepared receipt contracts

This scaffold does not claim that repairs, functional tests, preflights, cache proofs, or counters have passed. `performance-plan.json` remains `frozen: false` until root completes its gates and runs `freeze-performance-plan.py`.

Build receipts retain the prior complete-input contract: `baseline-build-receipt.json` supplies the actual fixed baseline source, immutable binary/hash, complete production input hashes, build command/environment/profile and toolchain. `candidate-build-receipt.json` supplies the qualified commit/tree, immutable candidate binary/hash, isolated worktree, complete production delta including deleted paths, baseline receipt hash and complete-input extension hash. The exact production classifier and Git/worktree/binary guards remain in `prepare-candidate-build.py` and `measure.py`.

Each functional gate is JSON with `status: "passed"`, `profile: "debug"` or `"optimized"`, `qualified_source_commit`, `binary`, `binary_sha256`, `binary_sha256_before_after_identical: true`, `selected_findings_passed: 18`, `selected_findings` containing exactly the 18 IDs in `scope.json`, `no_skips: true`, `preservation_status: "passed"`, and equal positive `preservation_passed`/`preservation_expected` counts. Extra or historically accepted failures must be reported separately from this passing preservation packet. Root supplies the actual selected/preservation evidence and its exact counts.

The new cache gate is JSON with `status: "passed"`, one `selected_finding` from `scope.json`, `qualified_source_commit`, `baseline_binary_sha256`, `candidate_binary_sha256`, and these evidence-backed boolean assertions:

- `baseline_finding_reproduced`
- `candidate_finding_fixed`
- `stale_cache_rejected`
- `corrected_null_reuse_verified`
- `source_guards_verified_at_start_and_end`
- `all_retained_cache_snapshot_sizes_and_hashes_verified_at_end`

Its directory must retain the actual fixture, commands, phase results, cache snapshots, hash/size manifests and independent reference evidence. The runner copies that entire directory and the exact gate as `cache-upgrade/report.json`. No historical BSS finding or fixed sequence of old phase exits can satisfy this gate. Phase-specific values belong in the new proof's fixture declaration and actual results.

`baseline38-preflight.json` retains the uninstrumented `measure.py --prepare-only` report. `supplemental-baseline-preflight.json` retains all five uninstrumented archive/LTO/Loong checks against the actual new baseline. Inputs, commands and correctness oracles retain the inherited exact-byte contracts. Root may run the copied `baseline-tagged-supplemental-preflight.py --tag TAG`; the older d112/e155 migration/finalization helpers are retained for helper lineage and are not entry points for this batch.

Once source and helper work has ended, run `freeze-performance-plan.py --debug-gate PATH --optimized-gate PATH --cache-gate PATH`. It verifies all gates, preflights and full source trees, binds all helper/metadata/gate hashes, then opens the counter gate. Run `run-performance-qualification.py` with the same paths and a fresh `--tag TAG --run`. Omit `--run` to print the queue without executing commands. Every attempt gets a new `/tmp/open18-performance-TAG` namespace, and the lossless archiver retains rejected or interrupted attempts as well as accepted ones.

For the final selected18 packet, root can set the positive preservation total to **348** only after all 33 expanded methods pass without skips: 315 accepted prior methods plus 33 expanded methods. Preserve all 318 prior outcomes and identify the exact three baseline-known `ifunc_order` failures separately; they do not count toward either positive total. Include `preservation_components` with each packet’s expected/pass counts and result path/hash, `known_preservation_failures` with the three identities and baseline evidence, the selected18 result path/hash, and `manual_proofs` linking the named-anchor runtime/ELF comparison receipts. Those additional evidence fields remain in the immutable gate whose hash the frozen plan pins. This paragraph declares the contract, not completed acceptance.
