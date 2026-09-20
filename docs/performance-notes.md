# Retained performance experiments

These historical measurements explain a few implementation choices. They are
not current scorecards. Full original comments and workload context are
recoverable with `git show 4527d30b:<source-path>`; current measurement rules
are in [BENCHMARKS.md](../BENCHMARKS.md).

## Relocation and output copying

Experiments in `bald-output-apply` and `bald-output-bytes` found:

| Candidate | Observation | Decision |
|---|---|---|
| Software-prefetch relocation entries 16 ahead | W6 write ratio 0.970, control 0.960; W10 1.034, control 1.032 | Keep the sequential walk |
| Store section bytes in each output job | Jobs grew from 32 to 48 bytes; 63,011 fewer last-level reads but 63,790 more writes | Keep compact jobs |
| Cache the last symbol resolution | Ripgrep instructions +0.53%; W10 instructions +0.16% and cycles +2.0%, despite frequent repeated symbols | Keep dense per-file array lookups |
| Hoist PC32/PLT32 dispatch | Essentially unchanged instruction and branch-miss counts | Keep the match |
| Non-temporal output stores | Only 7.7% of output bytes belonged to copies of at least 8 KiB; only 0.5% were also relocation-free | Keep ordinary stores |
| Hash build-ID chunks alongside copy jobs | None of 30 one-MiB chunks in the mold self-link were written solely by copy jobs | Hash after all writers finish |

Symbol bounds checks and the early NONE-relocation skip are semantic
requirements, not tuning candidates. Non-allocated relocation targets are
not index-validated by the parser; NONE relocations must not resolve symbols.

## Merge-fragment lookup windows

`FRAG_BUCKET_SHIFT` trades lookup scan length against bucket construction.
A one-worker sweep of matched plain builds measured total link instructions:

| Shift | W5 | W6 | W8 | W10 |
|---:|---:|---:|---:|---:|
| 4 | 47,724,859 | 377,321,713 | 446,377,776 | 571,213,960 |
| 5 | 46,769,048 | 377,208,146 | 446,254,161 | 562,001,359 |
| 6 | 46,292,092 | 377,269,763 | 446,326,200 | 559,688,300 |
| 7 | 46,159,427 | 377,523,239 | 446,572,134 | 562,809,615 |
| 8 | 46,324,130 | 378,071,582 | 447,145,371 | 571,913,751 |

Six favored the most merge-heavy workload. The other workloads were flatter;
retuning this constant requires more than one workload.

## Worker counts and allocation

On an i9-14900K, 16 workers instead of 32 reduced wall time across six tested
workloads (ratios 0.72–0.86). Idle workers compete with serial work for CPU
resources, so automatic policy accounts for workload size and SMT topology.
Those old measurements do not specify today's complete routing policy.

A count-only estimate undersized a Rust link with 74 input arguments but
58 MiB of extracted archive contents. Byte-aware estimation improved the
measured minimum from 26.26 to 21.52 ms. Estimation stops once the policy can
decide or its filesystem-probe budget is exhausted.

A pure bump allocator reduced allocation instructions but lost memory reuse
and touched more cold pages. The magazine allocator combines bump allocation
with size-class free lists; compare end-to-end links when changing it.
