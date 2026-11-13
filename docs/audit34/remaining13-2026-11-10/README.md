> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Remaining Round13 campaign

This directory records the campaign beginning at main `02a73ac90b4502682123976b67d3f3ba7b7bc7cf`. The 13 selected Round13 findings are repaired in production commit `3c817515d04c3bc3cbe6ef58d5ae9d281d1daada`. Debug and optimized functional qualification and all 43 strict performance controls passed. The production fix commit is pushed to main.

The immutable optimized baseline is `/tmp/open53-optimized-candidate-98aa-bald`, SHA-256 `30441108043ff4948790ef48de32f2eec7fbcc4a05ce2fbcf866f92eb771d707`. It was actually built from `98aa38cbfe4a5916b5568a486074cf1ef743904f`; all 3,853 production paths and their Git blobs are identical to campaign main. `baseline-build-receipt.json` preserves the actual build provenance and complete manifest. It does not claim a rebuild of `02a73ac`.

`performance-plan.json` freezes the prior 43 workloads, exact fixture paths and argv, input hashes, independent correctness oracles, three alternating AB/BA/AB pairs, and a strict instruction increase below 1% for every paired median. All 43 now require byte-identical baseline and candidate images as well as their independent oracles. Both LoongArch controls start from corrected baseline behavior: same-section GOT size 0, cross-section GOT size 8,192, with all 1,024 exact addresses and payloads checked. The earlier cross-section output difference waiver does not carry forward.

Uninstrumented preparation passed all 43 baseline links. The main 38 inputs match their 230 frozen hashes and their output hashes match the previous accepted actual `98aa` images. The LTO512 independent runtime/schema oracle also passed. See `baseline38-preflight.json`, `supplemental-baseline-preflight.json`, and the fresh baseline Loong proofs in `loong-input-receipt.json`. This preflight preceded candidate counters; the accepted 43-control result is recorded below.

The new source guard compares the complete baseline production manifest plus the entire candidate delta, including removed files, against qualified Git, main, and the isolated build checkout. It also verifies input, helper, baseline receipt, source extension, and immutable executable hashes. Preparation and build capture require root coordination; no Cargo command was run for this preparation.

For a frozen candidate, root runs `prepare-candidate-build.py COMMIT TAG`, builds in `/tmp/recent100-perf-build` under the existing pinned environment/profile, then runs `capture-candidate-build.py IMMUTABLE_BINARY_PATH`. After functional qualification, run:

```sh
source /tmp/open53-env.sh
python3 docs/audit34/remaining13-2026-11-10/measure.py BASE CAND /tmp/recent100-performance-controls-expanded --output=/tmp/remaining13-TAG-main38
python3 docs/audit34/remaining13-2026-11-10/run-extra-archive.py /tmp/open53-longname-archive-diagnostic /tmp/remaining13-TAG-longname
python3 docs/audit34/remaining13-2026-11-10/run-extra-archive.py /tmp/open53-cpp-archive-diagnostic /tmp/remaining13-TAG-cpp
python3 docs/audit34/remaining13-2026-11-10/run-extra-archive.py /tmp/open53-lto512-diagnostic /tmp/remaining13-TAG-lto512
python3 docs/audit34/remaining13-2026-11-10/run-loong-got.py /tmp/open53-loong-near-got-diagnostic /tmp/remaining13-TAG-loong
```

Every attempt needs a fresh output namespace. Existing reports and raw traces are retained. Link driver, input, output, and working-directory paths stay unchanged; only reports, trace files, and copied image snapshots use the new namespace. The LTO worker remains outside parent-process instruction instrumentation, exactly as before; these controls do not establish elapsed-time or whole-worker parity.

The cache upgrade fixture now uses the newly reproduced IFUNCRUN03 s390x static-PIE alias failure. Independent LLD23 exits 0; baseline cold, cache seed and proven old null reuse each exit 1. `cache-upgrade-fixture.json` binds inputs, tools and helper hashes. Candidate acceptance must prove exits `[0,1,1,0,0]` and null reuse `[false,false,true,false,true]` across fresh, old seed, old reuse, unforced corrected rebuild, and corrected reuse. All cache files and derived shards are copied after every phase and retained hashes/sizes reverified at the end; legitimate side-shard updates between phases are allowed. The earlier DEFS02 fixture is already fixed and is not reused. This proof is uninstrumented and separate from the 43 controls. Run `cross_version_cache.py BASE CAND FRESH_OUT` only after the optimized candidate receipt and functional gate are ready.

`historical-debug-preservation.json` records lossless archival of three older debug executables. Full decompressed SHA-256 and size were verified before unlinking each original, and recovery commands and original metadata are retained. Optimized executables and the prior campaign report were untouched. Available disk increased from 275 MiB to approximately 1.2 GiB.

The selected packet reproduces all 13 failures on a fresh debug baseline and passes all 13 on both final candidates. The optimized baseline also fails all 13 after BERUN01 gains an exact section-content oracle; its original identical-string runtime check alone passed optimized output despite 299 malformed section payloads. IFUNCRUN01 retains byte-identical static controls and now additionally exercises the audited failing PIE path through a real ELFv1 loader. i386 runs through the configured private loader and QEMU. The source cap, path-attribute and import guards pass.

All 271 previous regression methods (217 preservation plus the prior 54-method primary packet) pass on both candidates. The expanded 288-method compatibility packet passes 285; three additional `ifunc_order` methods fail identically on the unchanged baseline. Their assertions remain intact, with evidence in `known-baseline-adjacency.json`. Three new adjacent model/group checks and 105 focused package tests pass. The supplemental IFUNC packet passes 40 reference/control comparisons and both native-alias architecture controls. The LoongArch TLS proof passes 96 links, 84 runtime checks and 24 preloads in each candidate profile. GNU's unmarked-descriptor neighbor crash and the current glibc 2.41 runtime boundary are recorded explicitly.

The final optimized binary is `/tmp/remaining13-optimized-candidate-3c817-bald`, SHA-256 `90d10ed1f961e234f8a914ebc9770a8529ca2686d9c3e307c9447ab165d4747a`. The full qualified production manifest has 3,855 paths, including the two new modules; the candidate delta has 30 paths. The independent cache upgrade packet passes runtime phases `[0, 1, 1, 0, 0]` and null reuse `[false, false, true, false, true]`, retaining each phase's image and complete cache shards. It establishes correct rejection and reuse across the actual binary upgrade; it does not attribute rejection solely to the namespace salt.

Ten agents contributed across inventory reconciliation, five implementation areas, compatibility review and performance qualification; root coordinated shared files, builds and publication. The public regression assertions remain active. `ifunc_order` only gains the same runtime-selectable executable helper used by the other suites, enabling an identical baseline/candidate comparison.

All 43 controls passed: byte-identical images, independent correctness oracles, and three alternating instruction-count pairs with every paired median strictly below +1%. The largest increase is +0.278987% (LoongArch same-input-section GOT); the cross-input shape is +0.275248%, LTO512 +0.160943%, and PPC64 calls -0.324413%. These measurements cover the declared controls and parent linker process; they do not establish elapsed-time or whole LTO-worker parity. Raw measurements, snapshots, cache phases and manifests are preserved in verified archive shards. No rejected candidate counter attempt occurred in this campaign.

`functional-raw.tar.gz` preserves all raw functional/build command logs byte for byte, with original relative names in `functional-raw-manifest.json`; every member was decompressed and SHA-256/size verified before removing the loose report copy. Extract it into this directory to restore raw log paths. JSON result summaries retain the original log hashes. Performance traces and cache snapshots are separately preserved in `accepted-3c817/raw-traces-*.tar.gz`.
