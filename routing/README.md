# ELF workload routing

Bald sizes its ELF worker pools from cheap workload facts. This page covers
the production policy and the decisions behind it. Exact
constants and precedence live in
[`crates/bald-pool-policy/src/lib.rs`](../crates/bald-pool-policy/src/lib.rs),
whose boundary tests cover every branch; estimate bounds live in
[`crates/bald-performance-policy/src/estimate.rs`](../crates/bald-performance-policy/src/estimate.rs).

## Production policy

`--threads=N`, `--no-threads`, and `RAYON_NUM_THREADS` (in that precedence)
select one pool of that width and disable automatic routing and refinement.
Explicit widths above 32 (64 for fewer than 512 inputs) on links with at least
64 inputs still get a narrower bootstrap pool for input expansion; below 512
inputs the remaining phases also cap at 12 workers.

Without an override, Bald first picks a host width:

- hosts with at most 8 logical CPUs use all of them;
- larger uniform hosts use their physical cores (at least 8);
- proven hybrid hosts use their performance cores;
- on SMT hosts, byte-large (at least 24 MiB) or dense (at least 512 inputs
  averaging 4 KiB) workloads add up to 8 siblings; the automatic width is
  capped at 24 on any SMT host.

All worker counts below are capped by that width.

### Pre-expansion route

The estimate stats at most 64 direct inputs, stops once it reaches 24 MiB, and
scales an undecided sample to the full input count. An unresolved library is
priced at 2 MiB. Decisions apply in order:

```text
inputs >= 512 and estimated bytes/input >= 4 KiB    => single 16
300 <= inputs < 500 and estimated bytes >= 24 MiB   => single 12
300 <= inputs < 500                                 => bootstrap 8, post 8
estimated bytes >= 24 MiB and inputs >= 16          => bootstrap 8, post 12
otherwise                                           => single-pool fallback
```

The two-stage routes need a worker capacity of at least 12. When an `8 -> 12`
route has an estimate of at least 256 MiB and an existing ext4 output that can
be rewritten in place, the post pool widens to the host width (at most 24 on
SMT hosts) and skips the refinements below.

When the table declines and the first 32 inputs average at least 32 KiB, the
archive-rescue estimate also prices the last 32 inputs. A combined endpoint
volume of at least 24 MiB selects `8 -> 12`. Explicit widths skip these probes.

The single-pool fallback starts from one worker per 16 inputs, floored at four,
and applies these corrections:

```text
exactly 2 direct files and estimate < 4 MiB          => 2 workers
small compiler-driver dynamic link                   => 4 workers
estimated bytes >= 8 MiB                             => full host width
inputs < 300 and estimate < 4 MiB                    => 4 workers
inputs >= 512 and estimated bytes/input < 4 KiB      => cap at 8 workers
otherwise                                            => count-based baseline
```

### Large inputs

ELF links with at least 64 inputs whose estimate reaches 16 MiB price every
input once. From a full total of 512 MiB, automatic routing sizes the link as
if `--threads=16` were given; from 1 GiB it uses 32, or 40 for links with at
least 16,384 inputs and under 4 GiB. The width is skipped when the host has
fewer physical cores. The census also pins workers to distinct physical cores:
16 for 512 MiB to 2 GiB when an existing ext4 output of 128 to 512 MiB will be
rewritten, and 32 from 2 GiB.

### Refinement after archive expansion

Expansion can reveal far more object work than the command line suggests.
These refinements reuse counts that expansion already produces; they add no
input scan and are disabled by explicit thread controls:

- `8 -> 8` becomes a fresh 16-worker pool when expansion finds at least 1,024
  units and either at least 336 command inputs plus 64 MiB of object bytes, or
  256 MiB of object bytes.
- `8 -> 12` becomes a fresh 16-worker pool when expansion finds at least 1,024
  units and 1 GiB of object bytes. This improves Godot and keeps the sub-GiB
  Clang link at twelve workers
  ([measurements](../scripts/results/article-improvements-2026-09-20/README.md)).
- A single pool of at most four workers becomes a fresh 16-worker pool when the
  command has at least 96 inputs and expansion finds at least 512 units and
  64 MiB of object bytes.
- Without `--gc-sections`, a 16-worker pool widens to 32 (capped by physical
  cores) once expansion finds at least 2 GiB of object bytes.

Workload records name the discarded pool in `intermediate_workers` and set
`refinement_phase` to `"expanded"`.

## Decision summary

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
| Archive-expanded byte/unit refinement | Shipped only for the bounded shapes above. |
| Tiny-member per-archive two-lane implementation | Rejected; phase wins did not survive end to end. |

The regression corpus is the 144-link captured-application corpus (133
projects, 15 capture populations, 135 non-LTO and nine full-LTO links).
