# Fixed 7aa baseline and original 46 qualification

Root runs all Cargo, Git, functional processes and counters. These commands are a preparation protocol, not evidence that any command passed. The task baseline stays `7aa9e89c49496ae2734298d1cfd0f4a5392d2de1`; its private optimized binary is `/tmp/open46-baseline-7aa9-optimized-bald` with SHA256 `a5b9895e7a7e45b17d4e0fda3bd90e84e61cb0f50449df8c6ea3fdc44926957d`. Keep `/tmp/recent100-perf-build` at that baseline. Candidate source uses a separate, clean worktree.

Run preflights and measurements sequentially, without concurrent Cargo/compiler/SDK workloads. Every attempt uses a fresh output directory. A failure remains a rejected or blocked attempt; preserve raw logs, traces, cache snapshots and source/build identities. Never replace the baseline, weaken an oracle, discard a selected method, or accept full-link fallback for the replacement control.

## Environment and baseline validation

Use the original LLVM18 environment for the 45 controls, separately from the genuine G++14/Clang19/MinGW functional SDK environment:

```bash
source /tmp/round14-final5-env.sh
R=/workspace/bald/docs/audit34/open46-2026-11-11
BASE=/tmp/open46-baseline-7aa9-optimized-bald
python3 "$R/refresh-performance-plan.py"
python3 "$R/measure.py" "$BASE" UNUSED /tmp/recent100-performance-controls-expanded --prepare-only --output=/tmp/open46-baseline-7aa9-main38-preflight
```

Verify all 38 actual report entries linked and passed their declared GNU/layout/independent semantic oracles and that the input map equals `performance-plan.json`. Only then copy that actual `report.json` to `baseline38-preflight.json`. Continue:

```bash
python3 "$R/baseline-tagged-supplemental-preflight.py" --tag 7aa9
python3 "$R/preflight-incremental.py" --out /dev/shm/open46-baseline-7aa9-incremental-preflight
python3 "$R/preflight-common-archive.py" --out /tmp/open46-baseline-7aa9-common-preflight
python3 "$R/cross_version_cache.py" "$BASE" "$BASE" /tmp/open46-cache-fixture-preflight-7aa9 --prepare-only
python3 "$R/refresh-performance-plan.py"
```

This validates 38+5 inherited controls, the 44th actual replacement and the 45th COMMON/archive control against the new fixed baseline. Replacement preparation runs the exact Valgrind wrapper with instruction collection disabled; it must report `Ir` summary zero, actual replacement, all 1,000 untouched bodies equal, and the original runtime/GNU outcomes. The selected GNU empty-INSERT fixture must demonstrate real GNU correctness and baseline cold, seed and NULL wrongness. No counted instructions run in this phase.

## Candidate capture and functional gate

After root completes the matching optimized Cargo build at the declared source, prepare against the existing candidate worktree. This helper performs no Git checkout and no build. For candidate3 the concrete arguments are:

```bash
python3 "$R/prepare-candidate-build.py" 038c3387f4e29f6426dde86b73facda174e71b7c candidate3 --worktree /tmp/open46-debug-build --target-dir /dev/shm/open46-optimized-target --build-log /tmp/open46-candidate3-final-optimized-build.log
python3 "$R/refresh-performance-plan.py"
python3 "$R/capture-candidate-build.py" /tmp/open46-candidate3-qualified-optimized-bald
```

The source guard classifies the complete repository, including custom package inputs, root `.cargo` and build scripts. It checks baseline HEAD and all 3,870 baseline input bytes; the complete candidate input set and bytes in both main and the receipt's separate candidate worktree; the exact Git delta, deleted paths and qualified HEADs; and helper, metadata, baseline receipt and extension hashes. All 43 controls and supplemental 44/45 import this same guard.

Both CLI profiles require all original 46 groups, all 47 primary methods including both split LLDLTORES-01 variants, both duplicate witnesses, and positive declared preservation. All 49 required methods use real Rust harnesses. Genuine i686 GCC12, G++14 and Clang19 SDK receipts and exact path-only GNU harness-copy diffs remain separately recorded; no assertion or fixture changes are authorized by this port.

An already completed 74-method packet may be grouped without rerunning it:

```bash
python3 "$R/group-functional-results.py" --summary ACTUAL_SUMMARY --results ACTUAL_RESULTS --plan EXACT_74_METHOD_PLAN --artifacts ACTUAL_ARTIFACT_MAP --identity ROOT_RUN_IDENTITY --profile debug --out FRESH_DEBUG_GATE
```

Repeat for optimized. The root identity receipt binds `qualified_source_commit`, `harness_source_commit`, `binary_sha256`, `plan_sha256`, `artifact_map_sha256`, `runner_path`, and `runner_sha256` to the completed invocation. Optional `provenance_receipts` entries bind additional build/SDK/adapter facts by `path` and `sha256`. Keep historical harness source separate from CLI production source. The importer verifies the completed runtime guards, every exact argv, raw log hash and one-pass/zero-fail/zero-ignore summary, artifact identities, all 49 selected witnesses and every declared preservation method. A manually supplied count cannot satisfy this gate.

## Matched candidate preflights and freeze

Once both functional gates pass, run fresh matched preflights with the ready private optimized candidate. Set `CAND` to that path:

```bash
python3 "$R/measure.py" "$BASE" "$CAND" /tmp/recent100-performance-controls-expanded --warm-context-preflight --output=FRESH_MATCHED_WARM_DIRECTORY
```

Verify its actual three warm-control/two-arm/six-zero-profile report and copy `report.json` to `43-matched-warm-context-preflight.json`. Then:

```bash
python3 "$R/refresh-performance-plan.py"
python3 "$R/preflight-incremental.py" --out /dev/shm/FRESH_MATCHED_REPLACEMENT_DIRECTORY --candidate "$CAND"
python3 "$R/refresh-performance-plan.py"
python3 "$R/preflight-common-archive.py" --out FRESH_MATCHED_COMMON_DIRECTORY --candidate "$CAND"
python3 "$R/refresh-performance-plan.py"
python3 "$R/cross_version_cache.py" "$BASE" "$CAND" FRESH_CACHE_UPGRADE_DIRECTORY
python3 "$R/refresh-performance-plan.py"
python3 "$R/freeze-performance-plan.py" --debug-gate DEBUG_GATE --optimized-gate OPTIMIZED_GATE --cache-gate FRESH_CACHE_UPGRADE_DIRECTORY/report.json
```

The cross-version proof preserves old seed and old NULL output/cache bytes, demonstrates unforced candidate rebuild of stale cache and corrected candidate NULL reuse, and requires candidate fresh/rebuild/NULL byte equality. It does not attribute a particular repair to cache namespace changes alone. The freeze requires all functional, baseline, matched warm/replacement/COMMON, cache, complete source, binary, helper and input gates. Do not modify a frozen helper, plan, metadata file, source, binary or gate during the attempt.

## Serialized counters

The inherited 43 workload descriptors and all declared fixture bytes remain unchanged. Run supplemental 44 and 45, then the original 43 pipeline, sequentially in fresh namespaces:

```bash
python3 "$R/measure-incremental.py" /dev/shm/FRESH_COUNTER44_DIRECTORY
python3 "$R/measure-common-archive.py" FRESH_COUNTER45_DIRECTORY
python3 "$R/run-performance-qualification.py" --tag FRESH_TAG --debug-gate DEBUG_GATE --optimized-gate OPTIMIZED_GATE --cache-gate FRESH_CACHE_UPGRADE_DIRECTORY/report.json --run
```

Each of the 45 controls retains three AB/BA/AB pairs, strict per-control paired-median instruction growth below 1%, all six images byte-identical, and original independent semantic oracles. The metric is parent Callgrind `Ir`, one thread, no tracing of children. This does not claim elapsed-time parity or count work delegated to LLVM/compiler processes. Preserve every attempted run and failed preflight before preparing a subsequent candidate. Publishing a report requires an actual full success, not this runbook.
