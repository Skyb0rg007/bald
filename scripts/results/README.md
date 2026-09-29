# Benchmark and validation records

Each directory records one measurement or validation campaign. Current
results are summarized in [BENCHMARKS.md](../../BENCHMARKS.md), which links the
records it relies on.

Records nothing links to, and the raw run archives of the rest, are removed
once superseded. Git history no longer keeps them: on 2026-09-29 the history
was rewritten to drop every file under `scripts/results/` that is not in the
current tree, and the seven largest raw per-run record files below were
removed from the tree as well. Records this directory still names but does not
contain (older campaigns, and the files listed next) are gone from the
repository; the pre-rewrite history exists only as the maintainer's local
backups.

Also removed on 2026-09-29, all raw per-run records whose summaries and
verdicts stay in the campaign READMEs:

- `ext4-qualification-2026-09-20/wild-primary.json.gz`
- `article-improvements-2026-09-20/heldout.json.gz`
- `loss-attribution-2026-09-19/historical-aug25-144.json.gz`
- `captured-qualification-2026-09-27/wild-primary.json.gz` and `mold-primary.json.gz`
- `windows-2026-09-07/archive-resolution-blender-diagnostic.json`
- `windows-2026-09-06/windows-optim-icf-paired-blender.json`

`ext4-qualification-2026-09-20/mold-primary.json.gz` is kept because
`scripts/bench-corpus.py` reads it.

The 2026-09-28 removal covered:

- the directories no document or script referenced (`large-cpp-optimization-2026-09-20`,
  `many-core-qualification-2026-09-1{7,8}`, `wasm-2026-09-15`,
  `riscv-2026-09-15`, `cold-release-build-2026-09-20` and others);
- the remaining directories' `*records.tar.gz` archives, including split
  `.partNNN` files, and the intermediate `.profdata.gz` profiles in
  `merge-allocation-2026-09-21`.

`captured-fixes-2026-09-19`, `captured-optimization-2026-09-19` and
`latest-linkers-captured-2026-09-19` keep only the files the captured-corpus
qualification scripts read. Some kept records still name removed files; those
files are no longer in the repository.

Older removals are listed in [removed-artifacts-2026-09-20.json](removed-artifacts-2026-09-20.json).
