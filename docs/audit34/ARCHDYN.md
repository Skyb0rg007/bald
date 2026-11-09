# Audit 34 — ARCHDYN (dynamic-linking structures on non-x86 ELF targets)

Method: a C shared library + executable (PLT calls, function-pointer
equality across modules, copy relocations, TLS GD/LD/IE against library
variables, weak undefined, protected/hidden data, local pointers) compiled
with clang for arm, ppc32, ppc64 (ELFv1), ppc64le, s390x, sparc64,
loongarch64 and m68k, linked `-shared`/`-pie`/no-PIE by GNU ld 2.42 cross,
LLD 23 and bald in both personalities, and run under qemu-user against the
Ubuntu glibc 2.39 cross sysroots (`libc6-*-cross`); every bald output gave
the oracle result. Structural diffs (dynamic tags, relocation kinds per
symbol, PLT/GOT sections, `DT_PLTGOT`/`DT_PPC_GOT`, lazy slot contents,
`.dynsym` values) against the references, then minimal llvm-mc repros.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-ARCHDYN-01 | `_DYNAMIC` missing from `.symtab` of dynamic outputs unless an input names it; GNU ld 2.42 and LLD 23 always define it (lead from REPORTS) | wrong-output (low) | `bald-layout-assign-records/src/lib.rs` `metadata_locals` | `crates/bald/tests/audit34_archdyn.rs::dynamic_outputs_list_dynamic_in_the_symbol_table` | fixed |
| A34-ARCHDYN-02 | GNU mode ARM (also LoongArch): `_GLOBAL_OFFSET_TABLE_` not in `.symtab` when a GOT exists but no input names it; GNU defines it with the GOT (`want_got_sym`), as bald already does on x86-64 | wrong-output (low) | `bald-layout-assign-records/src/lib.rs` `metadata_locals` | `...::gnu_mode_arm_got_lists_the_global_offset_table_symbol` | fixed |
| A34-ARCHDYN-03 | GNU mode AArch64/ARM/RISC-V/s390x/SPARC64/m68k non-PIE: a writable data word naming a DSO function keeps a symbolic dynamic relocation; GNU ld 2.42 gives the function a canonical PLT entry (no relocation, `st_value` = PLT) | wrong-output (low) | `bald-layout-dyn-imports/src/lib.rs` `classify` | `...::gnu_mode_data_word_to_a_library_function_uses_a_canonical_plt` | fixed |
| A34-ARCHDYN-04 | SPARC64 (both modes) `R_SPARC_WDISP30` call and s390x GNU mode PLT call to a DSO function in an executable: undefined `.dynsym` `st_value` 0; GNU ld 2.42 (and LLD 23 on SPARC64) give the PLT entry as canonical address | wrong-output (low) | SPARC64 scan (WDISP30 as plain call); s390x GNU `st_value` choice | `...::sparc64_and_s390x_plt_calls_in_executables_give_a_canonical_address` | fixed |
| A34-ARCHDYN-05 | ppc64 ELFv2: an executable's undefined `.dynsym` entry drops the DSO definition's local-entry `st_other` bits (0x60); GNU ld 2.42 and LLD 23 copy them | wrong-output (low) | `bald-output-dyn-symbols` (undefined entries get visibility only) | `...::ppc64_undefined_dynamic_symbols_keep_the_library_local_entry_bits` | fixed |
| A34-ARCHDYN-06 | ld.lld mode ppc32: `_SDA_BASE_` is relocatable (`R_PPC_RELATIVE` in a PIE, so glibc Scrt1.o's word holds the load base); LLD 23 defines it absolute 0 with no relocation | wrong-output | `bald-layout-assign-values/src/lib.rs` (`_SDA_BASE_` arm) | `...::lld_mode_ppc32_sda_base_is_absolute_zero` | fixed |
| A34-ARCHDYN-07 | GNU mode ppc32: `_SDA2_BASE_` not provided ("undefined symbol"); GNU ld 2.42 provides it like `_SDA_BASE_` | rejection | `bald-elf-reserved-symbols/src/lib.rs` `is_linker_defined` | `...::gnu_mode_ppc32_provides_sda2_base` | fixed |
| A34-ARCHDYN-08 | ppc64 ELFv1 non-PIE: a data word naming a local IFUNC gets `R_PPC64_JMP_IREL` (24-byte descriptor copied over an 8-byte word; segfault under qemu+glibc); GNU ld 2.42 writes `R_PPC64_IRELATIVE` (bald's PIE path already does) | wrong-output (crash) | `bald-output-dyn-relocs/src/lib.rs` (non-PIE `abs64_sites` IFUNC words use `r_irelative`) | `...::ppc64_elfv1_non_pie_ifunc_data_word_uses_irelative` | fixed |
