> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../docs/audit34/ARTIFACTS.md).

# Newest 20 findings: repairs and qualification

The frozen selection contains **14 repaired findings, five findings already
passing at the fixed baseline, and one invalid GNU layout oracle**. The
50-method canonical regression plan passes its 49 positive methods; the
original invalid-oracle method remains unchanged and fails separately.
No canonical method is skipped or blocked.

The qualified source is `b5ea201e87f392c22bef55756c0f0655b346f566`.
All functional, helper, lint and comparative performance checks are complete.
This source was pushed to main before the evidence commit, which adds this
report without changing production source.

The selection is frozen at `c3267934eb` from the previously reported inventory;
implementation and baseline reproduction use `2e24b60d54`. Newer reports do
not replace members of this batch. [scope.json](scope.json) records every
selected method and its report commit. The updated GNU PE `.idata` expectation
counts once; its accompanying delay-load regression is preservation coverage.
[finding-status.json](finding-status.json) records the finding-by-finding
functional classification at `b5ea201e87`.

The repairs correct GNU PE import chronology, weak-default replacement,
singleton IAT permissions and read-only `.idata`; preserve input symbol order
in LLD partial output; implement the GNU PPC64 non-PIC shared-link rule; keep
AArch64 IFUNC GOT slots reachable; and repair INSERT markers, image bounds,
RELRO coverage, reservation file contents and TLS file extents. Integration
also preserves ordinary auto-imports, delay-loaded calls and earlier script
marker cases.

| Evidence | Verified checkpoint | Result |
| --- | --- | --- |
| Frozen 20 findings | `b5ea201e87` | 14 repaired, 5 already passing, 1 invalid oracle |
| Canonical 50-method plan | `b5ea201e87` | 49 positive passes; original invalid failure retained |
| Performance controls | `b5ea201e87` | 22 controls / 132 positive traces; worst +0.969955% |
| Affected-package helpers | `b5ea201e87` | 267 passed, 0 failed; 1 manual component benchmark ignored |

The ignored helper is `facts::bench_owner_facts`, explicitly marked as a
manual component benchmark requiring input from `bench-weak-owner.py`. It is
not a selected regression or a correctness pass. Empty helper and documentation
targets do not add test passes. The final helper run covers 49 affected packages and records 183 target
summaries; empty targets add no passes.

[The functional evidence](functional/summary.json) retains exact methods,
commands, tool preflight, source hashes, binary identity and individual logs.
[Harness adapters](harness/) change installation-path literals only; the
canonical fixtures, flags and assertions remain intact. The
[SDK provenance](sdk-provenance.json) records the actual compiler, reference
linker and runtime prerequisites. Earlier incomplete or misleading preflights
remain retained separately and receive no successful-validation credit.

The invalid method is
`gnu_static_empty_aligned_insert_after_rodata_keeps_rodata_read_only`.
Its assumption that an inputless ALIGN body always allocates no storage is
false: genuine GNU ld 2.44 produces writable NOBITS padding and loses RELRO
for the same script after an unused 16- or 48-byte constant changes the
incoming address. All five reference controls still print `ro 0`.
[Reference controls](script-alignment-oracle/README.md) retain tool identities,
input and output hashes, section/program headers and runtimes. The original
method was neither weakened nor converted into a pass. Two added helper
oracles that repeated its assumption were corrected explicitly;
[the merge declaration](script-merge-resolution.json) records their old and
new expectations and the reference evidence.

Performance acceptance follows [PERFORMANCE.md](PERFORMANCE.md): 21 primary
controls plus one GNU partial-link control, totaling **22 controls and 132
measured parent-process Callgrind traces**. Every control must satisfy its
output oracles and a paired-median instruction increase strictly below 1%.
The limits cover the linker parent; compiler/plugin worker instructions and
elapsed-time parity are outside that measurement.

[The first complete comparison](performance-attempt1-78a.json), against
`78a72d7e87`, is **rejected**. Its output oracles passed, but three instruction
budgets failed: LLD partial output and the GNU PE one-slot and 128-slot import
controls. Raw traces remain in the referenced archive. The subsequent B5
optimization specializes partial-link planning and indexes only PE import
aliases. The [qualified final comparison](performance-final.json) passes every control.
The worst paired median is **+0.969955%** (GNU PE 128 imports); LLD partial
output is **−2.813261%**, and GNU partial output is **+0.302512%**. No budget
was relaxed. The passed 9c checkpoint and rejected diagnostic history remain
separately identified.

[Independent raw-trace review](performance-independent-review.json) recomputes
all 22 medians from the 132 positive raw trace summaries, checks trace hashes,
exact control membership, binary/source identity and cache-path witnesses.
[audit-performance.py](audit-performance.py) reproduces this check; use its
`--raw-primary` and `--raw-supplemental` options when relocating archive contents.

[Lint evidence](lint-results.json) reviews all diagnostics from Clippy on the
49 affected packages, with workspace deny/forbid rules retained. Ten warning
rows map to unchanged baseline spans. Two duplicate rows identify one deliberate
`&Cow` argument in the cold import-cache helper: it preserves borrowed/owned
cloning without moving clone/drop work into ordinary symbol interning. No
unreviewed diagnostic remains. Strict `-D warnings` is blocked by the recorded
pre-existing dependency warnings; this is not a zero-warning claim.
[Source-policy checks](source-guards-merge.json) check the five Rust files
changed by the last merge; unchanged sources retain the complete prior
[format/path/wildcard checks](source-guards.log). The repository-wide wildcard
and 1,000-line crate checks pass on the merged source (1,197 crates).

[Supplemental AArch64 checks](aarch64-incremental-reserve/README.md) verify
all 1,024 IFUNC load encodings with 64 KiB relocated data and both generated
and hosted GOTs. Incremental reserve is capped to retain unsigned 15-bit reach;
a hosted GOT records a nonzero-address, zero-capacity protected area so growth
falls back to a full link. The compiled multipage test passes ordinary and
incremental links with lazy and immediate binding. The
[GNU partial-GC control](gnu-partial-gc/README.md) checks 32 dropped debug
referents and final-links to an executable that exits 42.
