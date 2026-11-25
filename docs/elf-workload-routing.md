# ELF workload routing

Bald sizes its ELF worker pools from cheap workload facts (input count,
estimated bytes, density, host topology). Constants and precedence live in
[`crates/bald-pool-policy/src/lib.rs`](../crates/bald-pool-policy/src/lib.rs),
whose boundary tests cover every branch; estimate bounds live in
[`crates/bald-performance-policy/src/estimate.rs`](../crates/bald-performance-policy/src/estimate.rs).

`--threads=N`, `--no-threads` and `RAYON_NUM_THREADS` (in that precedence)
disable automatic routing and refinement, although very wide explicit pools
on many-input links still get a narrower bootstrap pool for input expansion.

Without an override, the host width is all CPUs on hosts with at most 8, the
physical cores on larger uniform hosts, the performance cores on hybrid
hosts, and on SMT hosts up to 8 extra siblings for byte-large or dense
workloads, capped at 24. Pre-expansion routes then choose a single pool or a
two-stage (bootstrap, post-expansion) pool from the estimate; links of
512 MiB and up are sized like `--threads=16`/`32` and pinned to distinct
physical cores. After archive expansion, a few bounded shapes refine the pool
using counts expansion already produced (no extra input scan); workload
records name the discarded pool in `intermediate_workers` with
`refinement_phase = "expanded"`.

## Decisions

| Question | Decision |
|---|---|
| One global worker count | Rejected; input count, byte volume, density, and host capacity matter. |
| Automatic two-stage `8 -> 8` / `8 -> 12` pools | Shipped for measured pre-expansion bands. |
| Exact-two small direct-object leaf | Shipped at two workers. |
| Moderate byte-large links | Shipped as one 12-worker pool. |
| Dense high-fan-in links | Shipped as one 16-worker pool. |
| Ultra-tiny high-count links | Shipped with an eight-worker ceiling. |
| Lower or blanket single-eight leaves | Rejected: independent populations failed or lacked coverage. |
| Late relocation-count and retained-pool routes | Rejected on frozen overhead gates. |
| Archive-expanded byte/unit refinement | Shipped only for bounded shapes. |
| Tiny-member per-archive two-lane implementation | Rejected; phase wins did not survive end to end. |

The regression corpus is the 144-link captured-application corpus.
