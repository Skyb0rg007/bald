# Audit 34 (round 2) — GNU default-script emulation

bald's GNU personality without `-T`, compared with what GNU ld 2.44
(Ubuntu `binutils-*-linux-gnu` 2.44-3ubuntu1.3, every emulation listed in
the brief) produces for the same inputs: section order and flags,
section-to-segment mapping, segment alignment, and script/backend-defined
symbols, for exe, `-pie`, `-shared`, `-r`, `-z separate-code`/`noseparate-code`,
`-z relro`/`norelro`, `-z now`, `-N`/`-n`. Tests are in
`crates/bald/tests/audit34_gnudefault.rs`.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-GNUDEFAULT-01 | `-N` leaves the `.text` section `AX`; GNU ld makes the `.text` output section writable (`WAX`) on every ELF emulation | wrong-output (low) | built-in layout section flags (only segment flags get PF_W, `bald-layout-script-segments`) | `omagic_makes_the_text_section_writable` | failing |
| A34-GNUDEFAULT-02 | `.got` has `sh_addralign` 8 on 32-bit targets (i386, ARM, RISC-V 32, ppc32, m68k, SH-4); GNU ld and LLD use the word size | wrong-output (low) | crates/bald-layout-dyn-got/src/lib.rs:configure_got_section | `got_alignment_is_the_word_size_on_32_bit_targets` | failing |
| A34-GNUDEFAULT-03 | ppc32: `_SDA2_BASE_` is never defined (GNU ld: `.sdata2` + 0x8000), so a reference fails the link | wrong-decision | ppc32 linker-defined symbols (only `_SDA_BASE_` exists) | `ppc32_defines_sda2_base_at_sdata2_plus_0x8000` | failing |
| A34-GNUDEFAULT-04 | `.rodata` shares one rank with `.rodata1`, `.sdata2`, `.ARM.extab`/`.ARM.exidx` and read-only orphans, so input order can put them ahead of `.rodata` (GNU: `.rodata`, orphans, `.rodata1`, `.sdata2`, ...) | wrong-output (low) | crates/bald-layout-script-order/src/rank.rs:section_rank, crates/bald-layout-builtin-order/src/lib.rs:key | `rodata_precedes_rodata1_and_read_only_orphans` | failing |
| A34-GNUDEFAULT-05 | COPY-relocation storage: writable slots follow the input `.bss` (GNU's `*(.dynbss)` leads it) and read-only slots lead `.data.rel.ro` (GNU's follow the inputs) | wrong-output (low) | crates/bald-layout-dyn-copies/src/lib.rs:allocate | `copy_relocated_storage_leads_bss`, `read_only_copy_storage_follows_data_rel_ro_inputs` | failing |
| A34-GNUDEFAULT-06 | PT_TLS of a `.tbss`-only template has `p_offset` 0 instead of the section's file offset (both personalities; GNU ld and LLD use the offset) | wrong-output (low) | segment planning for TLS | `tbss_only_pt_tls_has_the_section_file_offset` | failing |
| A34-GNUDEFAULT-07 | A page-or-more address gap before an over-aligned section does not start a new PT_LOAD (GNU ld does); bald pads the file across it | wrong-output (low) | built-in segment mapping | `page_gap_before_an_over_aligned_section_starts_a_new_load` | failing |
| A34-GNUDEFAULT-08 | ppc64: `.tocbss` ranks as plain NOBITS and can land after a large `.bss`, out of TOC reach ("R_PPC64_TOC16_DS out of range"); GNU keeps it before `.sbss` | wrong-decision | crates/bald-layout-script-order/src/rank.rs:section_rank / crates/bald-layout-default-names/src/lib.rs:small_rank | `ppc64_tocbss_stays_ahead_of_bss_within_toc_reach` | failing |
| A34-GNUDEFAULT-09 | ppc64 ELFv1: `.opd` and `.toc1` are placed after `.data`, outside PT_GNU_RELRO; GNU ld puts them (ALIGN(8)) in RELRO ahead of `.got` | wrong-output (hardening) | crates/bald-layout-script-order/src/rank.rs:section_rank | `ppc64_elfv1_opd_is_relro_ahead_of_the_got` | failing |
| A34-GNUDEFAULT-10 | `.plt` has `sh_addralign` 16 on ARM, s390x, m68k and SH-4 in the GNU personality; GNU ld's is 4 | wrong-output (low) | crates/bald-layout-dyn-plt/src/lib.rs (`payload_alignment = 16`) | `arm_plt_is_word_aligned` | failing |
| A34-GNUDEFAULT-11 | RISC-V PIE/shared library without PLT entries still gets a 16-byte (8 on RV32) `.got.plt`; GNU ld makes none | wrong-output (low) | RISC-V `.got.plt` creation | `riscv_pie_without_plt_has_no_got_plt` | failing |
| A34-GNUDEFAULT-12 | ppc32/LoongArch/SH-4: `.sdata` ranks like a writable orphan, so an orphan read after it lands after `.sdata` (GNU: `.data`, orphans, `.sdata`) | wrong-output (low) | crates/bald-layout-default-names/src/lib.rs:small_rank | `writable_orphan_goes_between_data_and_sdata` | failing |
| A34-GNUDEFAULT-13 | A read-only NOBITS orphan is placed with the read-only data; GNU ld sends every NOBITS orphan after `.bss` | wrong-output (low) | crates/bald-layout-script-order/src/rank.rs:section_rank | `read_only_nobits_orphan_follows_bss` | failing |
| A34-GNUDEFAULT-14 | crtbegin/crtend `.ctors`/`.dtors` share `.fini_array`'s rank, so input order can put them ahead of it (GNU: `.fini_array .ctors .dtors .jcr`) | wrong-output (low) | crates/bald-layout-script-order/src/rank.rs:section_rank | `crtbegin_ctors_and_dtors_follow_fini_array` | failing |
| A34-GNUDEFAULT-15 | With no array/TLS inputs, `__init_array_start`/`_end` (and the preinit/fini/`__tdata_start` bounds) take the next section's aligned start, not GNU's `DATA_SEGMENT_ALIGN` dot | wrong-output (low) | crates/bald-layout-assign-values/src/lib.rs:init_array_bounds (`array_fallback`) | `empty_init_array_bounds_sit_at_the_data_segment_dot` | failing |
| A34-GNUDEFAULT-16 | ARM `__exidx_start`/`__exidx_end` (and `__rel[a]_iplt_*`) are absolute 0 when their section is absent; GNU defines them at the statement's address | wrong-output (low) | crates/bald-layout-assign-values/src/lib.rs:bounds | `arm_exidx_bounds_without_unwind_tables_are_not_zero` | failing |
