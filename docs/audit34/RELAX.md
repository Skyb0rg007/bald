# Audit 34 — RELAX: RISC-V and LoongArch linker relaxation

References: GNU ld 2.44 (riscv64/loongarch64 cross), LLD 23.1.1; programs run
under qemu-riscv64/qemu-loongarch64. Tests are in
`crates/bald/tests/audit34_relax.rs`.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-RELAX-01 | `R_RISCV_ALIGN`/`R_LARCH_ALIGN` padding is planned on the unrelaxed address assuming the section keeps it modulo the padding's alignment; under a script `SUBALIGN(n)` that premise fails and bald refuses links GNU ld 2.44 and LLD 23 align correctly (both arches, both personalities) | wrong-decision (valid link refused) | `crates/bald-layout-relax/src/lib.rs` `Section::plan`; `crates/bald-layout-relax-loongarch64/src/lib.rs` `plan_section` | `a34_relax_01_align_padding_under_subalign` | failing |
| A34-RELAX-02 | GNU-mode LoongArch: a RELAX-marked initial-exec `pcalau12i`+`ld.d` pair in an executable stays a GOT load; GNU ld 2.44 rewrites it to LE (`li.w` relaxed, `lu12i.w`+`ori` under `--no-relax`) | wrong-output (low) | `crates/bald-output-apply-loongarch64/src/lib.rs` (IE→LE arm gated on `layout.lld`) | `a34_relax_02_gnu_loongarch_relaxable_ie_becomes_le` | failing |
| A34-RELAX-03 | GNU-mode riscv gp relaxation: when the default script's `__global_pointer$` resolves to `__BSS_END__ - 0x800`, the planner still treats the section at gp-0x800 as moving with gp (margin 0), plans an edge access gp-relative, then refuses the link ("out of gp range after relaxation"); GNU ld 2.44 links it | wrong-decision (valid link refused) | `crates/bald-layout-relax/src/lib.rs` `GpWindow::new` | `a34_relax_03_gp_window_when_gp_follows_bss_end` | failing |
| A34-RELAX-04 | ld.lld-mode loongarch32: an executable's initial-exec `pcalau12i`+`ld.w` pair is never rewritten to LE (only the LA64 `ld.d` form is recognised); LLD 23 writes `nop; ori` and no `.got` | wrong-output (low) | `crates/bald-reloc-scan-loongarch64/src/lib.rs` `tls_ie_low_index` | `a34_relax_04_lld_loongarch32_ie_becomes_le` | failing |
