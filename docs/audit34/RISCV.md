# Audit 34 — RISC-V ELF (RISCV)

Round 8. Deep dive on RISC-V (rv64 and rv32, little-endian) ELF linking in
both personalities, excluding relaxation (RELAX.md) and attribute merging
(ATTRS.md), against GNU ld 2.44 (`riscv64-linux-gnu-ld`, Ubuntu 2.44 cross;
2.42 where noted) and LLD 23.1.1, with programs run under
`qemu-riscv64-static` against the Ubuntu 24.04 riscv64 glibc 2.39 sysroot.

Tests: `crates/bald/tests/audit34_riscv.rs`.

| ID | Title | Severity | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-RISCV-01 | ld.lld mode rewrites an `auipc` (`R_RISCV_PCREL_HI20`) beyond ±2 GiB into `lui` (GNU ld's `riscv_zero_pcrel_hi_reloc`); LLD 23 reports the relocation out of range | wrong-output (accepts invalid) | crates/bald-output-apply-riscv64/src/lib.rs `apply_section` (`lui_instead` not gated on `!layout.lld`) | `a34_riscv_01_lld_mode_does_not_rewrite_an_out_of_reach_auipc_to_lui` | failing |
| A34-RISCV-02 | GNU mode `-shared`: `R_RISCV_PCREL_HI20` against a default-visibility absolute symbol links (load address + constant); GNU ld 2.44 refuses "against absolute symbol" | accepts-invalid (wrong code) | crates/bald-reloc-scan-riscv64/src/lib.rs `check_direct_binding` (`gnu_local_direct` path; `absolute_global` ignores preemptible absolutes) | `a34_riscv_02_gnu_shared_pcrel_to_a_preemptible_absolute_symbol_is_refused` | failing |
| A34-RISCV-03 | GNU mode `-pie`/`-shared`: a lone `%lo` (`R_RISCV_LO12_I`/`_S`) naming a movable symbol is refused; GNU ld 2.44/2.42 link it with the link-time low 12 bits | wrong-decision (valid link refused) | crates/bald-reloc-scan-riscv64/src/lib.rs `scan` (`Demands::absolute_field` PIC refusal applies to GNU LO12) | `a34_riscv_03_gnu_pic_lone_lo12_links_with_link_time_low_bits` | failing |
| A34-RISCV-04 | GNU mode accepts `R_RISCV_PCREL_LO12_I` against a section symbol with a non-zero addend, pairing it with whatever HI20 sits at the section symbol's value; GNU ld 2.44 refuses ("%pcrel_lo section symbol with an addend") | accepts-invalid (wrong value) | crates/bald-output-apply-riscv64/src/lib.rs `apply_section` (`lo_value`) | `a34_riscv_04_gnu_pcrel_lo12_against_a_section_symbol_with_an_addend_is_refused` | failing |
| A34-RISCV-05 | ld.lld mode ignores LLD 23's `-z zicfiss=always` (CFI_SS not added to FEATURE_1_AND) and `-z zicfiss-report=`/`-z zicfilp-unlabeled-report=error` (no refusal) with a "-z ... ignored" warning | wrong-output (property note) / accepts-invalid | crates/bald-args-parse-b/src/core.rs `-z` handling; crates/bald-gnu-properties/src/lib.rs `merge` | `a34_riscv_05_lld_mode_riscv_cfi_options_act_like_lld` | failing |
| A34-RISCV-06 | GNU mode built-in layout without separate-code (RISC-V default): no `lang_size_segment` page-saving re-run of `DATA_SEGMENT_ALIGN`; `.data` at 0x110b2 where GNU ld 2.44 puts 0x11000 (moves `__global_pointer$`, `_end`) | wrong-output (layout/symbol values, low) | crates/bald-layout-builtin-segments/src/lib.rs (`page_saving_start` only for headerless x86) | `a34_riscv_06_gnu_data_segment_saves_a_page_like_lang_size_segment` | failing |
| A34-RISCV-07 | ld.lld mode `-pie`: a `.rodata` word naming a library's data object or function is refused; LLD 23 gives it a copy relocation / canonical PLT entry (same on x86-64 and AArch64) | wrong-decision (valid link refused) | ld.lld-mode read-only word import path (`readonly_word_import`, bald-reloc-scan; riscv `Self::WORD` arm) | `a34_riscv_07_lld_pie_readonly_word_to_a_library_symbol_uses_copy_and_canonical_plt` | failing |
| A34-RISCV-08 | `R_RISCV_TLSDESC_HI20` addend: always added to the descriptor slot (GNU ld 2.44 `-shared` drops it, so bald's `ld a1` reads 8 bytes into the descriptor) and never to the initial-exec slot of a relaxed descriptor (LLD 23 loads slot + addend) | wrong-output (GNU: run-time crash) | crates/bald-output-apply-riscv64/src/lib.rs `apply_section` (`TlsDescForm` computation) | `a34_riscv_08_tlsdesc_hi20_addends_follow_each_personality` | failing |

Verification: every test fails on `0d6ae9922b` main for the stated reason
(run through `/home/user/bald`'s `cargo test -p bald --test audit34_riscv`);
the expected behaviour was checked against GNU ld 2.44 and LLD 23.1.1 with
the same llvm-mc objects.
