# Benchmark and validation records

Each directory records one measurement or validation campaign. Current
results are summarized in [BENCHMARKS.md](../../BENCHMARKS.md), which links the
records it relies on.

Records nothing links to, and the raw run archives of the rest, are removed
once superseded; Git history keeps them. Everything removed on 2026-09-28 is
intact at commit `ffa210e8`:

```sh
git checkout ffa210e8 -- scripts/results/<directory>
```

That removal covered:

- the directories no document or script referenced (`large-cpp-optimization-2026-09-20`,
  `many-core-qualification-2026-09-1{7,8}`, `wasm-2026-09-15`,
  `riscv-2026-09-15`, `cold-release-build-2026-09-20` and others);
- the remaining directories' `*records.tar.gz` archives, including split
  `.partNNN` files, and the intermediate `.profdata.gz` profiles in
  `merge-allocation-2026-09-21`.

`captured-fixes-2026-09-19`, `captured-optimization-2026-09-19` and
`latest-linkers-captured-2026-09-19` keep only the files the captured-corpus
qualification scripts read. Some kept records still name removed files; restore
them from the commit above.

Older removals are listed in [removed-artifacts-2026-09-20.json](removed-artifacts-2026-09-20.json).
