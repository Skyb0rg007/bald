> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../ARTIFACTS.md).

# Original 25 findings: fixed baseline and preparation

This new task fixes exactly the 25 confirmed findings selected at
`223b8073f40013f68dfb50854dcf211f314755b2`. Its fixed task-start baseline is
`b2a585f2c796e052d0532d468a6ed53a03a2511e`, pulled before repairs began.
The completed open35 report, its cbab baseline, accepted 7cf measurements and
retained rejected attempts remain immutable historical evidence.

Preparation is not functional or performance acceptance. Baseline binding,
all original method runs and every preflight/counter run are performed by root.
The baseline begins `baseline_ready: false`; the master plan begins
`frozen: false`. Previous accepted outputs do not open either new task gate.

The functional plan requires exactly **140 original exact Rust methods** in
each profile: **25 selected +115 preservation**, including the prior112 and
three already passing audit40/41 methods. The canonical source manifest pins
34 complete original suite files at cbab and10 at223. The root identity must
supply `harness_source_commits` equal to that manifest's per-file mapping;
production source/binary identities remain separate. All original assertions,
inline fixtures, compiler/linker flags and expected values remain mandatory.
The only adapters are genuine installed tool/sysroot paths and the declared
authentic SDK prefixes: three GNU cases use GCC13 and one prior CET case uses
CET-enabled GCC14 startup files. SDK package/signature provenance is retained.

All **45 inherited performance controls** retain their exact kernels, input
bytes, measured client arguments/cwd, independent oracles and strict limits:
three AB/BA/AB pairs; per-control paired median parent-process Callgrind Ir
increase **strictly below1%**; all six output images byte-identical. Isolated
compiler/plugin workers and elapsed time are outside the instruction claim.
Only raw counter/report output namespaces move to executable tmpfs
`/dev/shm/open25-performance-TAG`; measured client arguments remain unchanged.
The safe actual-replacement and COMMON64/archive8192 controls remain44 and45.
CI stays manual-only and is not dispatched.

Root execution order:

1. Build b2 with the existing optimized profile and preserve its complete
   production Git input tree at `/dev/shm/open25-baseline-source`. Bind actual
   successful build/private CLI facts with `bind-baseline-build.py --facts FILE`.
   Facts require `source`, `binary`, `binary_sha256`, `binary_bytes`, `build_log`,
   `build_log_sha256`, actual producer `worktree`, preserved `immutable_worktree`,
   `profile: ci-test`, `cargo_target_dir`, `environment_script`, `compiler`,
   `cargo`, `build_command: [cargo,build,-p,bald,--profile,ci-test]` and
   `build_environment` with debug0 and incremental0. The compiler prefix can be
   reused only after both original producer and preserved full production trees
   match the immutable catalog and binding has completed.
2. Run `refresh-performance-plan.py` after declared preparation metadata changes.
   Execute fresh baseline38 `measure.py BASE BASE FIXTURE --prepare-only
   --output=FRESH`, fresh five-control `baseline-tagged-supplemental-preflight.py
   --tag FRESH`, baseline-only `preflight-incremental.py --out FRESH_SHM` and
   `preflight-common-archive.py --out FRESH_SHM`. Publish their actual reports;
   none are copied from the previous task.
3. Run `cross_version_cache.py BASE BASE FRESH_SHM --prepare-only` for the new
   selected empty-label-before-data witness. It must prove GNU correct and
   baseline wrong for cold, seed and NULL reuse. The fixture then freezes exact
   input/reference hashes; later full proof must additionally show candidate
   cold fixed, unforced stale-cache rejection and corrected NULL reuse, without
   changing fixture/cache paths or deleting the old cache. This is unmeasured
   supplemental correctness evidence and never substitutes for an original
   method or any measured workload.
4. Prepare/build/capture a clean qualified candidate. Refresh hashes between
   `prepare-candidate-build.py` and `capture-candidate-build.py`. Run all140
   methods per profile with `run-packet.py --case-env
   functional-case-environment.json`, retaining full logs/artifact/binary/SDK
   guards. Import actual results using `group-functional-results.py` with the
   mixed per-file harness identity map; no skipped/blocked cases are accepted.
5. Execute fresh matched zero-collection warm-context preflight for the three
   warm controls, plus candidate matched actual-replacement44 and COMMON45
   preflights and the full selected cache-upgrade proof. Refresh preparation
   identities after each declared JSON update. Freeze only after every gate is
   satisfied with `freeze-performance-plan.py --debug-gate FILE
   --optimized-gate FILE --cache-gate FILE`.
6. Stop all other heavy work. Keep source/helper/metadata/input/binary identities
   frozen. Run the serial43 pipeline, then `measure-incremental.py FRESH_SHM`
   and `measure-common-archive.py FRESH_SHM`. Retain every rejected/partial
   attempt and verify lossless SHA256 archival before any new frozen attempt.
   Publish final45 acceptance and commit only after all measurements complete.

`helper-lineage.json` and `preparation-validation.json` record only static
lineage/input/source checks. They do not claim a build, test, link or counter
was executed by preparation. Root may rotate derivable Cargo caches using the
separate guarded `/tmp/open25-clean-derivable-cache.py`; every executable,
native build output, canonical harness and immutable private CLI must survive.
