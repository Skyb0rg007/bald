# Audit 34 — RELOCRUN (round 11 strict criteria)

Round 11 strict criteria (same as round 10): only (A) wrong run-time
behaviour, (B) linker crash, (C) output a real consumer rejects, (D) valid
link refused.

Method: a generator of random-but-valid assembly programs per target
(`_start` + raw syscalls, no libc) that exercise rarely emitted relocation
types with negative, large and odd addends against local labels, globals in
other objects, section symbols, merged-string labels, far symbols behind
large PROGBITS/NOBITS padding, absolute symbols and weak undefined symbols,
from code and from `.data`/`.rodata`/`.data.rel.ro`. Each probe recomputes
the expected value through an independent addressing path at run time and
marks a byte; the program writes the marks. Every program is assembled with
GNU as 2.44 (clang for the ARM/Thumb near-literal forms), linked by bald as
`ld` and as `ld.lld` and by GNU ld 2.44 and LLD 23 as static exe, PIE (run
through the target's ld.so), shared library + driver, and `-r` then final
link, and run natively or under qemu-user.

| ID | Cat | Title | Severity | Location | Test | Status |
|----|-----|-------|----------|----------|------|--------|
| A34-RELOCRUN-01 | B | GNU-mode static link with an undefined weak symbol panics (index out of bounds) when no `.symtab` is written: `-s`, or the stripped stub-sizing retry of a large ARM output (8 MiB `.text`) without `-s`. Regression from `3e375755f9` | crash | `crates/bald-layout-assign-records/src/lib.rs` `apply_locality` (omitted-weak loop indexes an empty `records`) | `crates/bald/tests/audit34_relocrun.rs::gnu_strip_all_with_an_undefined_weak_symbol_links_and_runs` | fixed (bounds guard; test failed on `7541a69b0b`) |
| A34-RELOCRUN-02 | D | GNU mode refuses `R_PPC64_REL16DX_HA` (246, `addpcis rT, (sym-.)@ha`, POWER9) that GNU ld 2.44 links (program runs, exit 42). ppc32 `R_PPC_REL16DX_HA` is missing as well (not counted separately) | build break | `bald-reloc-scan-ppc64` / `bald-output-apply-ppc64` (no arm; "relocation type 246 ... is not supported") | `crates/bald/tests/audit34_relocrun.rs::gnu_ppc64_rel16dx_ha_addpcis_links_and_runs` | failing |
| A34-RELOCRUN-03 | D | GNU mode refuses the absolute 34-bit prefixed-immediate family, e.g. `R_PPC64_D34` (128, `pli rT, sym`, POWER10), that GNU ld 2.44 links (program runs, exit 42); `D34_LO`/`D34_HI30`/`D34_HA30`/`ADDR16_HIGHER34`... likewise absent | build break | `bald-reloc-scan-ppc64` / `bald-output-apply-ppc64` (no arm; "relocation type 128 ... is not supported") | `crates/bald/tests/audit34_relocrun.rs::gnu_ppc64_d34_pli_links_and_runs` | failing |
| A34-RELOCRUN-04 | D | ld.lld mode LoongArch: a `GOT_PC_HI20`/`GOT_PC_LO12` load of a non-preemptible symbol beyond the 32-bit `pcalau12i` reach (behind 5 GiB of NOBITS) is refused ("out of range") instead of staying a GOT load as in LLD 23 (program runs, exit 42). Regression from the A34-LLDOPTS-09 repair | build break | `crates/bald-output-apply-loongarch64/src/lib.rs` `apply` (`R_LARCH_GOT_PC_HI20 if rebase_got && (lld_got_low.is_some() \|\| pcala_reaches(..))`) | `crates/bald/tests/audit34_relocrun.rs::lld_loongarch_got_load_of_a_far_symbol_stays_a_got_load` | failing |
