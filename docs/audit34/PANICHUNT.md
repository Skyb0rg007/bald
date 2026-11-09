# Audit 34 — PANICHUNT: whole-linker crashes

References: GNU ld 2.44 (riscv64 cross), LLD 23. Tests are in
`crates/bald/tests/audit34_panichunt.rs`.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-PANICHUNT-01 | riscv64: an `R_RISCV_ALIGN` whose padding starts inside a relaxed-away `%tprel_add` instruction panics "attempt to subtract with overflow" (`remap` is not monotonic inside a deleted range; the planner's overlap check compares against the total deleted byte count, not the last deletion's end); GNU ld 2.44 and LLD 23 link it | crash | `crates/bald-output-apply-riscv64/src/lib.rs` `apply_section` (ALIGN arm, `end - start`); `crates/bald-layout-relax/src/lib.rs` `Section::plan` (`off < deleted`) | `a34_panichunt_01_riscv_align_inside_deleted_tprel_add_does_not_panic` | failing |

Checked and clean (no panics): x86-64 64-bit absolute/PC/GOT/PLT/SIZE/TLS
relocations with addends at i64::MIN/MAX and `--defsym` values near 2^64;
`.quad`/`.long` data relocations with extreme addends on i386, ppc32/64,
riscv32/64, loongarch64, s390x, sparcv9, mips64el, hexagon; 2 GiB common
alignment, 4 GiB NOBITS, 1 MiB TLS alignment, `-z max-page-size=2^63`,
`--image-base` near the top (all clean errors or correct links), across
exe/pie/shared/-r/--emit-relocs/--gc-sections/--icf=all/pack-relative-relocs
in both personalities. Structured mutation fuzzing was not done this round.
