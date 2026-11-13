> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Round14 repair campaign preparation

The campaign begins at main `80b81388053ac3400d449b1bb4c4852a826bd4fb`. This directory currently contains preparation only; it claims no repaired finding, accepted candidate, or performance counters.

The immutable optimized baseline must be freshly built from80b, expected at `/tmp/round14-optimized-baseline-80b813-bald`. Earlier90d10/3044 executables have different production source and cannot substitute. The fresh build is ready, SHA-256`d7034526e135d58d9058fa4f697dc29d225e0d522a80c246e4bd7ca91b4f0bd6`, with actual80b build receipt and full3855production-path manifest. All43unmeasured baseline links and independent oracles pass (`baseline38-preflight.json` and `supplemental-baseline-preflight.json`); no candidate counters have run.

`performance-plan.json` preserves the43 workloads, exact input/driver/output/cwd argv paths and input hashes, independent correctness oracles, strict byte equality for every baseline/candidate image, and three alternating AB/BA/AB instruction-count pairs with every paired median strictly below+1%. Input receipts now bind the fresh80b baseline and its unmeasured preflight. No counters have run. Keep old reports and raw traces untouched; every new run gets a new output namespace.

The main38 runner uses the unchanged `/tmp/recent100-performance-controls-expanded` fixture. Supplemental archive/LTO and Loong roots retain their original frozen paths. Only report, copied image and trace output paths move to the new round14 namespaces. The LLVMgold worker is outside parent instruction instrumentation, matching the inherited controls; this does not establish elapsed-time or whole-worker parity.

`historical-debug-preservation.json` records lossless archival of older debug executables and duplicate build outputs. Every decompressed hash and size was verified and recovery metadata written before unlinking an original. Current80b debug and all optimized executables were protected.

The new FIXREGRESS11-02 cache fixture is frozen and baseline-preflight validated: the native INSERT-before-BSS program exits1 for cold, cache-seed and proven old null reuse; actual GNU2.44 exits0. `cache-upgrade-fixture.json` binds all3input hashes, both fixture source files, helper and GNU reference hashes. Every phase cache/shard snapshot is preserved and verified. Candidate acceptance must prove exits[0,1,1,0,0] and null reuse[false,false,true,false,true] under identical argv/output/cache paths; it remains unclaimed. The old IFUNCRUN03 seed is already correct in80b and was not reused. Run `cross_version_cache.py BASE CAND FRESH_OUT` only after candidate receipt+functional gate.
