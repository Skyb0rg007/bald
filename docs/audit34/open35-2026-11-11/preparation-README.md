# Original 35 findings: preparation and fixed baseline

This is a new task/report. Its fixed task-start baseline is
`cbab622c8ed521b86da8d028fe63faa9a92f1635`, pulled from latest main before the
35-finding repair agents started. The original selection was confirmed at
`cdc006de084c090548f82a31e80f1d58ababcc90`. The older completed report in
`../open46-2026-11-11/integration-96ad-2026-11-11` is immutable historical evidence;
its old 7aa baseline and accepted measurements are not this task's baseline.

Preparation is not a build, test, correctness or performance acceptance. The
baseline receipt starts with `baseline_ready: false`; the performance plan starts
with `frozen: false`. No copied baseline output/preflight can open either gate.

`functional-plan.json` declares exactly 112 original Rust test methods: the
35 selected methods plus the prior 74 positive witnesses and three already
passing audit38 replacement witnesses. `group-functional-results.py` imports
completed guarded runs only, verifies each exact method's original full suite
bytes at the recorded harness commit, and requires all 112 passes with no skips.
The recorded historical harness source and actual qualified production source
remain separate identities. All original assertions and inline fixture bytes are
required. Genuine independent CET/GCC14 diagnosis variants are recorded in
`prerequisite-evidence.json`; they supplement the canonical methods. Resolve
genuine intended GNU/SDK/startup prerequisites before claiming the canonical
passes. Never change expected results, forge property notes, or relabel a native
variant as an original Rust method.

The 45 existing performance contracts retain the same workloads, input bytes,
measured client arguments, independent oracles and strict policies: three
AB/BA/AB pairs, per-control paired median parent-process Callgrind Ir increase
strictly below 1%, and byte equality across all six outputs. Controls 1–43 use
the inherited main pipeline; control 44 is an actual safe replacement beside
1,000 untouched functions; control 45 has 64 COMMON collisions and 8,192
unextracted archive symbols. Child plugin/compiler workers and elapsed time
are outside the instruction claim. The new selected BSS-end-marker cache proof
is unmeasured and must independently prove baseline wrong/candidate fixed/stale
cache rejected/corrected NULL reuse before freezing.

Root execution sequence (not executed by preparation):

1. Build the fixed cbab source in an immutable production worktree, retain the
   successful optimized `ci-test` build log, and copy the CLI privately. Supply
   actual build facts to `python3 bind-baseline-build.py --facts FACTS.json`.
   Facts use the previous root schema: `source`, `binary`, `binary_sha256`,
   `binary_bytes`, `build_log`, `build_log_sha256`, `worktree`, `profile`,
   `cargo_target_dir`, `environment_script`, `compiler`, `cargo`, `build_command`,
   and `build_environment`; optional `built_binary` is SHA checked as well.
   `worktree` honestly identifies the actual completed-build producer prefix.
   To reuse that prefix and its existing Cargo target/cache for the candidate,
   first create a separate sparse cbab worktree preserving all catalogued
   production files and provide its path as optional `immutable_worktree`.
   Bind before reusing the producer prefix: both producer and preserved trees
   must match cbab and all 3,888 source hashes at binding. The receipt records
   `baseline_build_producer_worktree` separately from `baseline_worktree`.
   Afterward, ongoing guards check the preserved source tree and private CLI;
   they do not falsely claim the historical producer prefix remains cbab.
   The utility verifies the completed log and all 3,888 baseline production
   inputs, including native adapters, .cargo and third-party inputs. It does
   not build or execute the CLI. This identity may be bound once, never rolled.
2. Refresh preparation identities explicitly with `refresh-performance-plan.py`.
   Prepare fresh baseline38 evidence with `measure.py BASE BASE
   /tmp/recent100-performance-controls-expanded --prepare-only --output=FRESH`,
   retain the raw attempt, and publish its report as `baseline38-preflight.json`.
   Run `baseline-tagged-supplemental-preflight.py --tag FRESH_TAG` for the five
   archive/LTO/Loong baseline controls. Run baseline-only
   `preflight-incremental.py --out FRESH_SHM` and
   `preflight-common-archive.py --out FRESH_SHM`. The first also validates the
   actual-replacement geometry with instruction collection disabled.
3. Validate the new selected cache fixture before candidate proof with
   `cross_version_cache.py BASE BASE FRESH_OUT --prepare-only`. A baseline
   reproduction is mandatory; retain a failed geometry attempt if any.
4. Freeze a qualified production commit; prepare/build/capture its private
   optimized CLI using `prepare-candidate-build.py` and
   `capture-candidate-build.py`. Root runs all 112 canonical/preservation cases
   in debug and optimized profiles and imports the guarded results with
   `group-functional-results.py`. Retain tool/SDK/adapter provenance receipts.
   Use `run-packet.py --case-env functional-case-environment.json` to prepend
   the authentic GCC13 SDK only for the two declared audit38 GNU reference
   cases, and the authentic CET GCC14 SDK only for the declared audit39 CET
   case. All other methods inherit the ordinary PATH. The runner permits only
   `path_prefix` overrides, preserves exact method argv and records each
   override/effective PATH and the manifest's guarded path/SHA/content. The
   root identity receipt must contain `case_environment` with `path`, `sha256`,
   parsed `manifest`, and a nonempty `provenance_receipts` list of SDK receipt
   `{path, sha256}` pairs. The importer checks all these against actual files
   and raw case rows. No test assertion, fixture or skip rule changes.
5. Refresh preparation hashes after the declared metadata changes. Perform
   fresh matched baseline/candidate preflights: `measure.py BASE CAND
   /tmp/recent100-performance-controls-expanded --warm-context-preflight
   --output=FRESH`, plus `preflight-incremental.py --candidate CAND --out
   FRESH_SHM` and `preflight-common-archive.py --candidate CAND --out FRESH_SHM`.
   Retain/publish the matched warm report as
   `43-matched-warm-context-preflight.json`. Run the cache proof without
   `--prepare-only` to a fresh directory.
6. Explicitly freeze with `freeze-performance-plan.py --debug-gate DEBUG
   --optimized-gate OPT --cache-gate CACHE`. This checks all gates and full
   immutable baseline/candidate/main production source sets, native inputs,
   helper/metadata hashes and private binary hashes. Only then may root execute
   `run-performance-qualification.py --run --tag FRESH_TAG --debug-gate DEBUG
   --optimized-gate OPT --cache-gate CACHE` and the supplemental 44/45 counters.
   Keep every rejected attempt; use the archival helper before any new frozen
   attempt. No helper, input, source, baseline, oracle or binary changes during
   counters.

`helper-lineage.json` and `preparation-validation.json` record the preparation's
static checks and parent immutability. They do not claim test or counter runs.
`historical-cli-resource-preservation.json` records 805,402,767 net bytes safely
recovered from five obsolete task-created private CLIs after lossless SHA and
before/after stat/use checks. Current qualified CLIs and every baseline remain
untouched. `restore-historical-cli.py ORIGINAL_PATH` restores exact bytes, mode
and mtime from a verified archive without executing it. The historical
`/tmp/current-open-bald-99ec9e610d` symlink needs its archived target restored
before historical use. New inode/ctime and access time are not historical
identity claims.
