# Benchmark and validation records

This directory holds only data that scripts, CI or docs still use:

- expected-pass and allow lists read by `scripts/nightly.sh` and
  `.github/workflows/deep-validation.yml` (`gnu-ld-testsuite`, `gold-testsuite`,
  `ld64-cross`, `mold-testsuite`, `nightly`, `rad-testsuite`, `wild-testsuite`);
- fixtures and reference data loaded by `scripts/test-*.py` and
  `scripts/bench-*.py`;
- campaign summaries linked from `BENCHMARKS.md`, `docs/` and other READMEs.

Keep raw benchmark evidence outside Git. Commit a short summary, plus any small
file a script reads, and nothing else.

Current results are summarized in [BENCHMARKS.md](../../BENCHMARKS.md).
On 2026-11-09 about 300,000 files of campaign evidence (3.5 GB) were removed.
Kept summaries may link to files that no longer exist; recover them from
commit `431a45deb`, for example
`git show 431a45deb:scripts/results/<campaign>/<file>` or
`git restore --source=431a45deb -- scripts/results/<campaign>`.
