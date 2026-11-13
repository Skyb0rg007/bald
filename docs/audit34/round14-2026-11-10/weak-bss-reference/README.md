> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Weak binding and BSS reference controls

The GNU weak-policy probe linked 36 cases on nine targets using GNU ld 2.44. x86 and PowerPC accept both switch values; AArch64, ARM, SPARC64, RISC-V and LoongArch warn and ignore both values. The policy unit matrix also covers the other supported architectures, both personalities, all option states and both normalization entry points. This reference probe is not a candidate runtime claim.

The BSS packet compares 36 cases (two programs × six script orders × three output modes) against actual GNU ld 2.44: a real `.bss` plus orphan `.sbss`, and an absent `.bss` plus orphan `.sbss`. The inserted `.keep` must remain outside the clear range for BEFORE fragments and inside it for AFTER fragments. Both `.sbss` and `.bss` must be cleared, and `_end` must cover the final inserted output.

The fresh candidate C5 debug binary SHA256 `2bd6f91996e248127c6067e97be97358a3db41569ad5c0903d32a621f2829e84` passes all 36 comparisons. The unchanged optimized baseline `d7034526…` passes 18/36; interim C4 `ced7474…` passed 35/36. C4's absent-`.bss` static-PIE AFTER case returned 5 versus GNU/baseline 1; the final narrow fallback correction resolves it. Candidate hashes were verified before and after every packet. These are additional scenarios for the existing FIXREGRESS11 findings, not additional bug IDs.

To replay, source the pinned tool environment and run `python3 verify-combinations.py /absolute/path/to/bald /fresh/scratch/directory`. It assembles the stored fixtures, links with GNU and bald, executes every image, and retains commands, status and complete symbol/section layouts. GNU's absolute layout differs in unrelated file-page choices; the comparison checks actual program behavior.

GNU tools for s390x, m68k and SH-4 were unavailable in this private SDK, so `gnu-default-bss.json` does not claim actual tool coverage for those three targets. The original primary runtime assertions and previous DEFSCRIPTT regression remain active.

Final serial helper execution now sets candidate-only `--no-fork --threads=1`, `RAYON_NUM_THREADS=1`, and a60-second timeout on each compiler/linker/reader/runtime subprocess. GNU arguments and all existing output comparisons remain unchanged. The old helper is retained as `verify-combinations-before-process-bounds.py`; prior receipts are untouched. Root runs the helper inside `bounded-run.py` with a child-process wall-time limit, serially with other jobs. These process-policy edits do not claim a new runtime result.
