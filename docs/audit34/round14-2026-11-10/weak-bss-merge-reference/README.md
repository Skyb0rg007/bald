> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# GNU x86 INSERT data-bound reconciliation

Upstream `140f72ec5a` places x86 `_edata` at the `.data1` statement, before an AFTER `.data1` fragment. The earlier DEFSCRIPTT regression also requires orphan `.sdata` to remain below `_edata`. Actual GNU ld 2.44 places x86 orphan `.sdata` after `.data` and before `.data1`, so retaining both rules requires physical ordering and statement-event identity to agree.

`gnu-reference.json` records 24 actual GNU links: with/without a real `.data1`, with/without orphan `.sdata`, INSERT BEFORE/AFTER `.data`, `.data1` and `.rodata`. It retains exact commands, source/object/image hashes, full section/symbol layouts and values relative to the ordinary data symbol `dv`. The four assembly fixtures and replay helper are stored here. This initial record is GNU reference evidence, not a candidate qualification claim.

The reconciled code keeps the upstream x86 `.data1` assignment cutoff, the existing target-specific BSS cutoffs, and the Round14 orphan `.sbss` handling. x86 orphan `.sdata` uses the existing `.data` host during GNU INSERT sorting, bound queries, same-host AFTER placement, and missing-anchor resolution. No shared metadata or allocations are added; links without GNU INSERT retain their old path. Other backends retain their explicit small-data statements.

To compare a frozen candidate, source the pinned tool environment and run `python3 verify.py /absolute/path/to/bald /fresh/scratch/directory`. The helper compares `_edata`, `__bss_start`, `_end`, and (when present) `sd`, relative to `dv`. The old DEFSCRIPTT and new FIXREGRESS11 regression assertions remain active; this packet adds merge-boundary controls rather than new bug IDs.

The merged debug candidate from `6b08cd17658cf7a0e123b70edb8e258640e2a783`, SHA-256 `c9fd8462531c6ed379640d93118a7f0301dd168f19b0b7a074ca9b894b6c02c7`, passes all 24 comparisons (48 links). `accepted-debug.json` binds the helpers and raw output. The helper now bounds candidate links to one thread and no fork; its original version and resource-only change receipt remain preserved.

The matching optimized candidate from the same source, SHA-256 `0bc9530e0b129fb5df63fd70937a55b18387efb396ac23fbc996430ba1dd1014`, also passes all 24 comparisons. `accepted-optimized.json` and `candidate-merged-optimized-raw.json` preserve this separate optimized run; no candidate counters ran in this packet.
