# Exact powers of two in cardinality estimation

Baseline: `b65004f58c679bc666a0fa1a171acc3416b52b13`.

`bald-cardinality::Cardinality::capacity` estimates distinct symbol/fragment
counts to reserve hash tables. Each estimate sums 512 terms of `2^-register`.
The old implementation calls integer exponentiation for each term. The new
implementation constructs the f64 exponent bits directly: `(1023-r) << 52`.
For every possible u8 register, the result is a normal, exactly representable
power of two. This includes arbitrary bytes supplied through `from_registers`,
not just registers produced by `insert`. Summation order, zero counting,
small-range correction and rounding are unchanged. No allocation, dependency,
lookup table, unsafe code or CPU-specific instruction is introduced.

## Measurements

Sixteen balanced A/B rounds on CPU 0, Rust 1.99, real release profile. Sketch
creation/insertion and result checking are outside the timer. Each timed sample
makes 10,000 capacity queries through black_box; the paired driver checks exact
capacity equality. `measurements.json` includes every sample, binary hashes,
compiler, host, affinity, output identity and paired intervals.

| Sketch | After/before time | 95% paired interval |
|---|---:|---:|
| empty | 0.2733 | 0.2716–0.2750 |
| single inserted hash | 0.2721 | 0.2715–0.2726 |
| 100 inserted hashes | 0.2728 | 0.2712–0.2743 |
| 10,000 inserted hashes | 0.2732 | 0.2709–0.2756 |
| 1,000,000 inserted hashes | 0.2817 | 0.2643–0.3003 |
| all register bytes | 0.2221 | 0.2173–0.2270 |
| every register 255 | 0.2682 | 0.2652–0.2713 |

Representative time per query falls from approximately 1.5 microseconds to
0.41 microseconds. This is a component improvement, not an end-to-end linker
speedup claim.

## Reproduction and validation

Build and freeze each revision's `capacity` executable in separate directories:

```
cargo bench --locked -p bald-cardinality --bench capacity --no-run
python3 scripts/bench-components.py --suite cardinality --before DIR --after DIR --rounds 16 --cpu 0 --output FILE
```

The benchmark and suite are added by this change. To reproduce the baseline,
keep the harness and restore the baseline `src/lib.rs`.

Differential tests compare exact final capacities against the original powi
formula for all 256 constant register values, versions with a zero register,
and 1,024 deterministic mixed/sparse arrays. Existing duplicate/distinct-stream
and shard-conditioned accuracy tests also pass. Debug and release-semantics
tests, dependent merge-core tests, all-target clippy, formatting and the crate
size, wildcard-import and path-attribute guards pass.

## Rejected work in this audit round

Eight-byte GNU C-string hash folding sped up long names and mixed batches by
roughly 10–15%, but slowed some 16/17-byte names by 5–8%. A four-byte prologue
retained long-name gains but regressed 20-byte names by about 12%. Neither
variant is included.

GCC LTO symbol-table SIMD and bounded-word searches gave large long-string
gains, but regressed short-record controls. Restricting the change to COMDAT
keys, outlining it, and trying scalar prefixes did not consistently preserve
those controls. All scanner changes and their exploratory tests were removed.
The accepted change is confined to cardinality estimation and its harness.
