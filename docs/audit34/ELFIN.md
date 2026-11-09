# Audit 34 — special ELF input symbol and section kinds (ELFIN)

References: GNU ld 2.44 (x86-64/AArch64/RISC-V cross builds) and 2.42 (system),
LLD 23.1.1 (pinned), LLD 18 where noted. Tests are in
`crates/bald/tests/audit34_elfin.rs`; every one failed on origin/main for the
stated reason when filed.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-ELFIN-01 | ld.lld `.deplibs`: specifier tried as a path, then `-l:name`, then `-lname`; LLD 18/23 try `-lname` first, then the exact name in `-L` dirs, then the path (picks `L/foo` over `L/libfoo.a`) | wrong-output | crates/bald-elf-driver-inputs/src/lib.rs `dependent_library_kind` (its unit test asserts the old order) | `a34_elfin_01_lld_deplibs_search_library_name_before_exact_file` | failing |
| A34-ELFIN-02 | ld.lld final link drops non-alloc `.gnu.warning.SYM` sections; LLD 23 copies them | wrong-output (low) | crates/bald-layout-bin-names/src/lib.rs `section_disposition_in` | `a34_elfin_02_lld_keeps_non_alloc_gnu_warning_symbol_section` | failing |
| A34-ELFIN-03 | ld.lld: duplicate `__x86.get_pc_thunk.bx` tolerated only for i386 linkonce definitions; LLD 23 `reportDuplicate` skips that name on any machine and section | rejection | crates/bald-resolve-shard-state/src/lib.rs `glibc_thunk_duplicate` (name check alone matches LLD) | `a34_elfin_03_lld_accepts_any_duplicate_get_pc_thunk_bx` | failing |
| A34-ELFIN-04 | GNU `.symtab`: hidden/internal definitions are always `LOCAL` with visibility kept; GNU keeps non-dynamic ones `GLOBAL HIDDEN` in executables and clears visibility (`LOCAL DEFAULT`) on forced-local ones (shared, version-script `local:`) | wrong-output | GNU `.symtab` record binding (crates/bald-layout-assign-records `symtab_record_unless` and its callers) | `a34_elfin_04_gnu_symtab_binding_and_visibility_of_hidden_definitions` | failing |
| A34-ELFIN-05 | STT_COMMON input type lost: GNU `-r` default keeps the input type, LLD 23 keeps it in `-r`, final `.symtab` and `.dynsym`; bald writes STT_OBJECT | wrong-output (low) | crates/bald-output-rel-metadata/src/lib.rs `common_symbol`; final common records | `a34_elfin_05_stt_common_input_type_is_kept` | failing |
| A34-ELFIN-06 | GNU built-in layout: a PROGBITS `.tbss.*` input ahead of `.tdata` puts `.tbss` before `.tdata`; GNU's script keeps `.tdata` first | wrong-output (low) | GNU built-in TLS output ordering | `a34_elfin_06_gnu_tdata_precedes_progbits_tbss` | failing |
| A34-ELFIN-07 | GNU: a COMDAT group member named `.gnu.linkonce.*` is discarded as a duplicate of its own group ("undefined symbol"); GNU handles group members only through the group | rejection | crates/bald-resolve-comdat/src/lib.rs `dedup_linkonce` (skip SHF_GROUP members in GNU mode) | `a34_elfin_07_gnu_comdat_member_named_linkonce_is_kept` | failing |
| A34-ELFIN-08 | ld.lld output `sh_flags` drop OS-specific input bits (SHF_GNU_RETAIN, 0x400000); LLD 23 ORs all input flags | wrong-output (low) | crates/bald-layout-bin-types/src/flags.rs `add` | `a34_elfin_08_lld_output_flags_keep_os_specific_input_bits` | failing |
| A34-ELFIN-09 | GNU: reference to an SHF_EXCLUDE section via a section symbol reports "`' referenced ... discarded section `.exc'" (empty name, no ` of FILE`) | wrong-diagnostic (low) | crates/bald-elf-section-edits/src/lib.rs (local `dropped_locals` report) | `a34_elfin_09_gnu_excluded_section_reference_names_the_section_symbol` | failing |
