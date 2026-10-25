# PDB injected-source name normalization

Baseline: `1022092e7fda321a4242bbb2f1ae7550bef66eea`.

`bald-pdb-model::injected::virtual_name` previously lowercased into one String,
then replaced separators into a second String. It now replaces separators once
and lowercases that owned String in place. These operations commute: ASCII
lowercasing does not change slash/backslash, and separator replacement does
not change letters. UTF-8, embedded NULs and non-ASCII case behavior are
preserved. Both outputs have the same bytes and retained capacity.

Every measured nonempty input uses one allocation instead of two, with half
the requested bytes; empty input still allocates nothing. No extra pass,
lookup table, dependency, unsafe code or CPU-specific feature is added.

## Timings

Sixteen balanced paired rounds, CPU 0, Rust 1.99 release profile, identical
argv[0]. Fixture construction and result fingerprinting are outside the timer;
normalization, allocation and output destruction are timed. `measurements.json`
records every sample, binary hashes, compiler, affinity and output identity.
All 20 cases improve, including a 4 KiB name whose gain is only about 5%.
Typical names take 0.37–0.64 times baseline time (about 1.6–2.7x faster).

| Input | After/before time | 95% paired interval |
|---|---:|---:|
| lowercase basename | 0.516 | 0.499–0.533 |
| uppercase basename | 0.536 | 0.494–0.582 |
| normalized backslash path | 0.447 | 0.438–0.455 |
| mixed path | 0.583 | 0.569–0.597 |
| all slashes | 0.615 | 0.592–0.639 |
| Unicode path | 0.581 | 0.564–0.599 |
| embedded NUL | 0.526 | 0.516–0.536 |
| 4 KiB path | 0.949 | 0.913–0.986 |

These are component results, not an end-to-end PDB/linker speedup claim.

## Exact allocation counts

`allocations.json` uses the existing System-delegating counting allocator in
`heap_info`, extended with shared normalization fixtures. Only the operation is
counted. Input creation, fingerprinting and printing are outside the counter.
Every measurement is repeated in a fresh process and must match exactly.
Output size/capacity/fingerprint are identical between arms.

| Operation | Allocations before → after | Requested bytes before → after |
|---|---:|---:|
| lowercase basename, 11 bytes | 2 → 1 | 22 → 11 |
| Unicode path, 216 bytes | 2 → 1 | 432 → 216 |
| 4 KiB path | 2 → 1 | 8192 → 4096 |
| complete 64-source descriptor construction | 334 → 270 | 42349 → 41463 |
| complete 1024-source descriptor construction | 5138 → 4114 | 687017 → 671743 |

The full construction cases remove exactly one allocation per source.
Reallocation counts, final stream bytes and capacities stay equal. Unrelated
named-stream table controls have exactly equal allocation counters too.

## Reproduction and validation

Build/freeze each revision's executables in separate directories:

```
cargo bench --locked -p bald-pdb-model --bench virtual_names --bench heap_info --no-run
python3 scripts/bench-components.py --suite pdb-virtual --before DIR --after DIR --rounds 16 --cpu 0 --argv0 virtual_names --output FILE
python3 docs/perf/2026-10-25/pdb-normalize/allocations.py --before DIR --after DIR --output FILE
```

For the baseline build, retain the new Cargo benchmark declaration, heap-info
adapter, fixture module and benchmark, but restore baseline `src/injected.rs`.
Timing uses the ordinary allocator; allocation counters run separately.

Tests compare the old/new compositions over ASCII/control bytes, Unicode,
embedded NULs, slash/backslash mixtures and 1024 generated lengths, including
exact output capacity. Existing frozen-reference tests also verify complete
source descriptors, duplicate-name errors and named streams. Model and PE-PDB
release-semantics tests, the new debug test, all-target clippy, formatting and
crate-size/wildcard-import/path-attribute guards pass.

## Rejected experiments

No table or record-padding production changes are included. Counterexamples
and source patches are retained under `rejected/`:

- Exact table reservation removed 15–17 reallocations on large tables but
  slowed 16,384/32,768 long-name cases by roughly 2.7–3.7x.
- Emitting the table directly into the final stream and reserving its original
  power-of-two capacity also retained those long-name regressions.
- Batching fixed key/value rows mostly gained 1–3%, but random-name cases
  regressed about 5%; the change was left out.
- Bulk record-padding append was not a reliable improvement over the existing
  1–3 ns helper. Its benchmark and differential test source are archived.

The `pdb-info` timing suite remains available for those table counterexamples.
Rebuild `info` with the archived patches and run the suite with identical
argv[0]. Rejected padding source uses the archived `records` bench (four
prefix offsets and the payload sizes present in `padding.json.gz`).
