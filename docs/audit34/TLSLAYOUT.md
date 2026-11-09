# Audit 34 — TLSLAYOUT: thread-local storage layout and TP offsets

References: GNU ld 2.44 (cross builds for x86-64, AArch64, ARM, RISC-V,
LoongArch, s390x, SPARC64, m68k, SH-4; the host's 2.42 agrees on the
x86-64 cases), LLD 23.1.1. Static and dynamic glibc programs with over-aligned
`.tdata`/`.tbss` (up to 64 KiB), every TLS model and TLSDESC were run under
qemu (x86-64 natively). Tests are in `crates/bald/tests/audit34_tlslayout.rs`.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-TLSLAYOUT-01 | GNU mode: an empty `.tbss`/`.tdata` output section (all inputs empty), which GNU ld strips, still shapes PT_TLS: an empty 64-aligned `.tbss` beside a 4-byte `.tdata` gives `p_memsz` 0x40 (GNU: 4), an empty `.tdata` alone a zero-sized PT_TLS (GNU: none) | wrong-output (low) | `crates/bald-layout-segments/src/lib.rs` `tls_layout_in` / `has_tls_sections` | `a34_tlslayout_01_gnu_empty_tls_sections_do_not_shape_pt_tls` | failing |
| A34-TLSLAYOUT-02 | GNU mode `-shared`: TLSDESC records go eagerly to `.rela.dyn` with no `DT_TLSDESC_PLT`/`DT_TLSDESC_GOT`; GNU ld puts them in `.rela.plt` (DT_JMPREL) with the lazy TLSDESC PLT entry and tags (x86-64; AArch64 and ARM likewise) | wrong-output (low, loader-visible) | GNU-mode TLSDESC dynamic relocation planning (no DT_TLSDESC_* anywhere) | `a34_tlslayout_02_gnu_shared_tlsdesc_records_are_lazy_plt_relocations` | failing |
| A34-TLSLAYOUT-03 | ld.lld mode without a script raises the first TLS section's `sh_addralign` to the PT_TLS alignment; LLD 23 keeps `.tdata`'s own alignment (`-N`, or TLS alignment above the page size), so `p_vaddr`, TLS symbol `st_value`s and LE offsets differ | wrong-output (low) | `crates/bald-layout-assign-sections/src/lib.rs` `order_sections` | `a34_tlslayout_03_lld_first_tls_section_keeps_its_own_alignment` | failing |
| A34-TLSLAYOUT-04 | GNU mode x86-64 executable: `_TLS_MODULE_BASE_` gets `st_value` 0 (PT_TLS start); GNU ld puts it at the end of the static TLS block (0x20 for `p_memsz` 0xc, `p_align` 0x20), so its TP offset is 0 and `.quad _TLS_MODULE_BASE_` holds that address | wrong-output (low) | GNU-mode `_TLS_MODULE_BASE_` definition | `a34_tlslayout_04_gnu_tls_module_base_is_the_static_block_end_in_executables` | failing |
| A34-TLSLAYOUT-05 | Static executable: an initial-exec access bald rewrites to local-exec still allocates its TP-offset GOT slot, leaving a dead `.got` (AArch64 `adrp`+`ldr :gottprel:`, both personalities, 16 bytes; LoongArch `%ie_pc_hi20`+`ld.d` in ld.lld mode, 8 bytes); GNU ld 2.44 and LLD 23 create no `.got` | wrong-output (low) | `crates/bald-reloc-scan-aarch64/src/lib.rs` (IE arm always `out.tp_offset`); LoongArch IE scan in `crates/bald-reloc-scan-loongarch64/src/lib.rs` | `a34_tlslayout_05_relaxed_initial_exec_keeps_no_got_slot` | failing |
