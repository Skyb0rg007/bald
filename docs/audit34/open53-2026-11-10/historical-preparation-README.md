# Open53 performance preparation

The new baseline is exact latest main
`5a14812f26e2a4d3d88320c5a63d2d3efbda37a4`. Its immutable optimized build and all38 uninstrumented baseline fixture
checks passed. No corrected candidate or new comparative performance acceptance
is claimed. Earlier recent100 evidence remains unchanged in its own folder.

All38 inherited workloads,230 input hashes, argv, independent correctness
oracles, three alternating pairs and strict less-than-1% instruction budget
remain unchanged. Two supplemental archive workloads retain their original
262 input hashes and exact-byte requirement. No prior instruction counter
is reused. The old fe99 baseline and accepted15e53 binary were verified and
preserved before reusing the clean isolated build tree.

Builds use default features, optimized ci-test, debug0,16 codegen units,
LTOoff, incremental0 and four jobs. Source receipts bind exact Git trees
and complete production path/digest sets; baseline capture is isolated from
later edits in the main workspace. The [plan](performance-plan.json) and
[baseline receipt](baseline-build-receipt.json) record the current state.

Three additional diagnostics were declared before candidate counters: GNU
LLVMgold512 exported noinline functions with one same-TU defined/used TLS
object, and two Loong1024 GOT shapes. Original38 plus two archives, oneLTO
and twoLoong shapes give43 distinct planned workloads. No counter has run.

The LTO fixture passes two byte-identical baseline cold links and independent
GNU2.44 export/TLS/runtime checks. Parent-process Callgrind covers the new
build_resolutions provenance collection; isolated LLVMgold codegen remains
untraced, so no full-worker instruction claim is made. See
[lto receipt](lto512-input-receipt.json).

The Loong same-input-section shape retains strict baseline byte equality.
Cross-input-section reserves the required8192-byte GOT instead of the old
zero-sized GOT: this intended fix has a predeclared independentLLD23 oracle
checking every1024 instruction pair, exact named address, target type/size/
hidden status/payload and reserved slot. Both baseline and both reference
images pass their declared arm-specific GOT requirements. See
[Loong receipt](loong-near-got-input-receipt.json). This does not change any
original38 oracle or budget.
