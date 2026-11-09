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
| A34-ARCHDYN-01 | `_DYNAMIC` missing from `.symtab` of dynamic outputs unless an input names it; GNU ld 2.42 and LLD 23 always define it (lead from REPORTS) | wrong-output (low) | `bald-elf-reserved-symbols/src/lib.rs` (reference-driven reserved symbol) | `crates/bald/tests/audit34_archdyn.rs::dynamic_outputs_list_dynamic_in_the_symbol_table` | failing |
| A34-ARCHDYN-02 | GNU mode ARM (also LoongArch): `_GLOBAL_OFFSET_TABLE_` not in `.symtab` when a GOT exists but no input names it; GNU defines it with the GOT (`want_got_sym`), as bald already does on x86-64 | wrong-output (low) | `bald-elf-reserved-symbols/src/lib.rs` | `...::gnu_mode_arm_got_lists_the_global_offset_table_symbol` | failing |
| A34-ARCHDYN-03 | GNU mode AArch64/ARM/RISC-V/s390x/SPARC64/m68k non-PIE: a writable data word naming a DSO function keeps a symbolic dynamic relocation; GNU ld 2.42 gives the function a canonical PLT entry (no relocation, `st_value` = PLT) | wrong-output (low) | `bald-reloc-scan-loop/src/demands.rs` `absolute_word_or_canonical` | `...::gnu_mode_data_word_to_a_library_function_uses_a_canonical_plt` | failing |
| A34-ARCHDYN-04 | SPARC64 (both modes) `R_SPARC_WDISP30` call and s390x GNU mode PLT call to a DSO function in an executable: undefined `.dynsym` `st_value` 0; GNU ld 2.42 (and LLD 23 on SPARC64) give the PLT entry as canonical address | wrong-output (low) | SPARC64 scan (WDISP30 as plain call); s390x GNU `st_value` choice | `...::sparc64_and_s390x_plt_calls_in_executables_give_a_canonical_address` | failing |
| A34-ARCHDYN-05 | ppc64 ELFv2: an executable's undefined `.dynsym` entry drops the DSO definition's local-entry `st_other` bits (0x60); GNU ld 2.42 and LLD 23 copy them | wrong-output (low) | `bald-output-dyn-symbols` (undefined entries get visibility only) | `...::ppc64_undefined_dynamic_symbols_keep_the_library_local_entry_bits` | failing |
| A34-ARCHDYN-06 | ld.lld mode ppc32: `_SDA_BASE_` is relocatable (`R_PPC_RELATIVE` in a PIE, so glibc Scrt1.o's word holds the load base); LLD 23 defines it absolute 0 with no relocation | wrong-output | `bald-layout-assign-values/src/lib.rs` (`_SDA_BASE_` arm) | `...::lld_mode_ppc32_sda_base_is_absolute_zero` | failing |
| A34-ARCHDYN-07 | GNU mode ppc32: `_SDA2_BASE_` not provided ("undefined symbol"); GNU ld 2.42 provides it like `_SDA_BASE_` | rejection | `bald-elf-reserved-symbols/src/lib.rs` `is_linker_defined` | `...::gnu_mode_ppc32_provides_sda2_base` | failing |
| A34-ARCHDYN-08 | ppc64 ELFv1 non-PIE: a data word naming a local IFUNC gets `R_PPC64_JMP_IREL` (24-byte descriptor copied over an 8-byte word; segfault under qemu+glibc); GNU ld 2.42 writes `R_PPC64_IRELATIVE` (bald's PIE path already does) | wrong-output (crash) | `bald-output-dyn-relocs/src/lib.rs` (non-PIE `abs64_sites` IFUNC words use `r_irelative`) | `...::ppc64_elfv1_non_pie_ifunc_data_word_uses_irelative` | failing |
| A34-ARCHDYN-09 | GNU mode ARM/s390x/m68k/SPARC64 non-PIE (SPARC64 PIE too): a data word naming an undefined weak symbol gets a symbolic dynamic relocation; GNU ld 2.42 resolves it to 0 at link time with no relocation or `.dynsym` entry (bald does so on x86; AArch64/RISC-V/LoongArch still list the name in `.dynsym`) | wrong-output (run-time binding) | GNU-mode undefined-weak export decision per target | `...::gnu_mode_executable_undefined_weak_words_resolve_to_zero` | failing |
| A34-ARCHDYN-10 | GNU mode ppc64 (v1/v2): an executable's absolute `@ha/@l` reference to a library's protected object (or any object under `-z nocopyreloc`) is refused; GNU ld 2.42 keeps `R_PPC64_ADDR16_HA/LO` dynamic text relocations (`DT_TEXTREL`) | rejection | ppc64 GNU-mode copy-relocation decision | `...::gnu_mode_ppc64_uncopyable_objects_become_text_relocations` | failing |
