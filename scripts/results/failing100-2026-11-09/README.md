> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../docs/audit34/ARTIFACTS.md).

# One hundred genuinely failing regressions

**Result: 100 failed before, 100 passed after, zero skipped.** The final optimized production source is `8883f999a00d28edc28cbcb381f93c4f497690ef`; 14 current-source expanded/GC/ICF controls also pass. See [checks.json](checks.json) for compilation, Clippy, formatting, unit tests, and repository guards.

This batch selects exactly 100 regression test methods that failed against main at `28416f0f90c4fc0ff61e7f4faead05b26cd50cf3`. It does not count methods already passing at that revision. The initial 302-method inventory found 129 failures. Three expectations contradicted independent GNU/LLD outputs and were excluded rather than weakened or counted.

[selection.json](selection.json) identifies every method. [final-baseline.json](final-baseline.json) records 100 failures, zero passes, and zero skips. [final-candidate.json](final-candidate.json) records the same methods using the exact same test executables; SHA-256 hashes of every harness appear in both results. The runner rejects skipped, missing, timed-out, or zero-test results. A single original harness embeds Cargo's linker pathname; `reference/binary-bind.c` redirects only that exact executable path to the selected linker, preserving arguments and assertions.

| Selected methods | Count |
| --- | ---: |
| COFF input/layout audit | 19 |
| GNU/LLD script audit | 17 |
| ELF input/symbol audit | 11 |
| Unwind audit | 9 |
| FIXREGRESS2 audit (scripts, ELF and LTO) | 8 |
| Objective-C audit | 2 |
| Older ELF/COFF/LTO witnesses | 6 |
| Mach-O incremental regressions | 19 |
| PE incremental regressions | 9 |
| **Total** | **100** |

Production repairs cover native COFF symbol/common/weak handling and layout; ELF symbol and archive resolution, relative relocations, GNU script geometry and extraction timing; unwind records and header eligibility; Objective-C roots and section grouping; and Mach-O/PE incremental proof and relocation ownership. Unsigned Mach-O patches reuse persisted page hashes and touch changed pages. PE proof preparation handles default aliases and ordered registries without adding a patch-time full-image scan. Ordinary PE links bypass COMMON collection when there are no COMMON symbols, and ELF symbol compaction selects GNU/LLD policy outside its loops.

## Reproduce the functional comparison

Build `bald` at baseline and candidate revisions with the same Rust toolchain. Compile the selected harnesses once from the baseline checkout, and reuse those executables for both runs. `artifacts.json` records this run's paths; regenerate it on another machine with `--build-harnesses --harness-source <baseline-checkout>`.

```sh
python3 scripts/results/failing100-2026-11-09/verify.py \
  --binary <baseline-bald> --expect-failure --output before.json
python3 scripts/results/failing100-2026-11-09/verify.py \
  --binary <candidate-bald> --output after.json
```

The environment needs GCC/binutils (GNU ld 2.44), LLVM 18 cross-object tools, the repository's pinned LLD 23.1.1, and MinGW tools. Exact tool versions are recorded in the proof files. The baseline linker SHA-256 is `df2f3311259905d22b0b05111472f043b50ed73581237c5fcc9f48eb65e25886`. The preserved original executable was losslessly compressed after the baseline comparison to make room for optimized builds.

## Scope and exclusions

`merge-rejected-candidate.json` is an intermediate rejected merge checkpoint. The final candidate proof above supersedes it.

The three excluded expectations and their independent references are listed in `selection.json` and `reference/`. They concern a dead weak archive definition, a direct Mach-O export ordinal, and RELR packing at even sub-word addresses. Each was replaced by a different method that actually failed the frozen baseline. Adjacent PE unit-oracle corrections and added merge/format safety controls are not part of the 100-method count.

## Performance method

`performance.py` compares optimized `ci-test` builds at the baseline and candidate revisions. It generates ordinary ELF, PE, and Mach-O inputs with 5,000 functions and relocations, requires byte-identical baseline/candidate ordinary outputs, and uses three alternating pairs of Callgrind instruction counts. The optimized baseline executable is built from the same frozen source revision; its hash is recorded separately from the functional baseline binary. The fixed ordinary-link rejection threshold is a median paired instruction ratio above 1.01. It also verifies a sparse Mach-O relink changes the target function from 41 to 42 and accepts the patch path. Fixture and executable hashes are recorded, and changed binaries or compiler interference invalidate a run.

Initial runs rejected ELF and PE instruction regressions; their summaries are retained as `performance-rejected-*.json`. Those results caused production hot-path fixes. No threshold was relaxed. Hardware PMU counters are unavailable in this container. No wall-time qualification is claimed: this 32 GiB overlay cannot satisfy the repository's 20 GiB free-space wall-time reserve alongside the builds and frozen harnesses. The instruction-only run retains the 10% disk safety reserve. These bounded controls are not a complete shipping benchmark scorecard.

Final [performance.json](performance.json) passes all three ordinary instruction guards: ELF -0.1428%, PE +0.3197%, and Mach-O +0.0119%. All three sparse candidate relinks accept `patch-link:` and produce machine code returning 42; the sparse instruction ratio is 0.2453 against the baseline full fallback. The performance candidate hash exactly matches the 100-test functional proof. [validation.json](validation.json) records the aggregate checks and evidence hashes.
