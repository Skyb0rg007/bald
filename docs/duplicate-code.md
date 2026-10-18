# Duplicate-code scans

Install the locked scanner with Node.js and npm (CI uses Node 24.19.0):

```sh
npm ci --prefix scripts --ignore-scripts --no-audit --no-fund
uv run --script scripts/check-duplicates.py
```

This runs **jscpd 5.4.1**, a native Rust engine distributed through npm.
`scripts/package-lock.json` pins the launcher and platform binaries, including
their integrity hashes. Installation needs network access; scanning runs locally.

Open `target/duplicate-code/exact/jscpd-report.html` and
`target/duplicate-code/near/jscpd-report.html` for source snippets. Each directory
also contains the engine's JSON report and a stable `findings.json` for comparisons.
Use `--mode exact` or `--mode near` to run one pass, and `--output DIR` to change
the report directory. Scanner failures and empty scans fail the command; existing
duplicates do not. The CI workflow's duplicate-code job uploads both reports.

## What the passes find

Both use [.jscpd.json](../.jscpd.json): Rust and Python under `crates/`, `scripts/`
and `fuzz/fuzz_targets/`; at least **100 matching tokens and 10 lines** per block.
They ignore whitespace and comments. Tests and test-support code are included;
fixtures, captured results, build outputs and installed tools are excluded.
Third-party code is outside the scan roots. Git-ignored files are excluded too.

- **Exact:** matching token sequences, including partial blocks inside functions.
- **Near:** also normalizes identifiers and literals, merges matching blocks with
  gaps of at most two lines, and compares function syntax trees at **0.85 minimum
  similarity**, with at least **50 normalized nodes** and 10 lines. The syntax-tree
  pass retains called function/method names and operators. Its node threshold
  replaces the token threshold for whole-function matches. jscpd excludes tests
  from this syntax-tree pass; the token passes still include them.

The near report labels matches `exact`, `renamed`, or `similar`, with `gap` or
`ast` as the similarity method. It is a separate search, so its findings are not
simply the exact report plus additional pairs. Renaming can extend or join matches.

## Reproducibility and interpretation

The runner checks the installed version and uses one worker. Stable reports keep
repository-relative paths, sort each pair and the findings, and omit timestamps,
source snippets and absolute checkout paths. They record the configuration and
normalization options. Compare **`findings.json`**, since the native reports contain
timestamps and absolute paths. Reproduce with the same checkout contents, config,
lockfile and ignore files; uncommitted source changes are scanned too.

```sh
uv run --script scripts/test-check-duplicates.py
```

This exercises the installed engine against Rust and Python fixtures: copied code,
comments/formatting changes, renamed variables/literals, an inserted statement,
excluded paths, and byte-identical reports from repeated runs.

Matches are review candidates. Normalization can connect unrelated relocation
tables, repetitive encoders, or small wrappers. Overlapping matches within a file
are possible. Test oracles intentionally implement behavior independently; sharing
their implementation with production code would weaken the tests. No duplication
percentage gate is enabled while the existing findings are being assessed.

## Exact-match review

All 121 findings from the initial exact scan have been reviewed: 103 were
refactored and 18 were retained with specific reasons. The final exact scan
reports those 18 retained matches. See the [review record](duplicate-code-exact-review.md)
and its [per-finding audit](duplicate-code-exact-review.json) for the decisions,
original locations and implementation commits.

## Near-match candidates

The near scan also surfaced areas worth reviewing beyond the exact matches:

- Fuzz harness generation and semantic models: the exact sweep shared compiler,
  process and failure-handling helpers while retaining distinct generation and
  checking logic. Normalized matches need review before sharing that logic.
- `crates/bald-elf-ppc32` and `crates/bald-elf-ppc64`: partially shared target
  machinery. Large normalized matches also include architecture constants, which
  alone do not justify an abstraction.

Two examples to retain: `bald-layout-bin-order`'s `place_first`/`place_last` are
thin public wrappers that already call one shared implementation. The `old.rs`
implementations under `bald-test-support-wasm-*` are independent test references,
so their similarity to production code is expected.
