# Audit 34 round 3 — COFF import libraries (IMPLIB)

lld-link `/implib`, definition-only `/def:` import libraries, `-output-def`,
and the COFF archive container, compared with LLD 23.1.1 lld-link (and
llvm-lib 18 for `/def:`), plus round trips (bald/LLD DLL × bald/LLD client,
x64 and i386, under wine; GNU ld 2.42 clients of bald's lld-link libraries).

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-IMPLIB-01 | Definition-only (`/def:` without inputs) import library names the DLL after `/out:` verbatim (`other.lib`), ignoring `LIBRARY`/`NAME` and LLD's `.dll` extension | wrong-output (program fails to load) | crates/bald-pe-driver-entry/src/import_only.rs `run` | crates/bald/tests/audit34_implib.rs::a34_implib_01_definition_only_import_library_names_the_definitions_dll | failing |
| A34-IMPLIB-02 | `-output-def` writes `DATA` for a function exported with the `DATA` keyword; LLD marks DATA by non-executable section only | wrong-output | crates/bald-pe-implib/src/lib.rs `lld_link_definition_file` | crates/bald/tests/audit34_implib.rs::a34_implib_02_lld_output_def_marks_data_by_section_not_keyword | failing |
| A34-IMPLIB-03 | `/` linker members and `//` long-name member sizes exclude their even padding (LLVM and GNU BFD include it: `\0` / `\n` inside the size) | wrong-output (bytes, low) | crates/bald-pe-implib-archive/src/lib.rs `write_named` | crates/bald-pe-implib-archive/tests/audit34_implib.rs::a34_implib_03_special_members_include_their_padding_like_llvm | failing |
| A34-IMPLIB-04 | First linker member lists `<name>` before `__imp_<name>` for each short import (LLVM: `__imp_` first, the member's symbol order) | wrong-output (bytes, low) | crates/bald-pe-implib/src/lib.rs `push_short_import` | crates/bald-pe-implib/tests/audit34_implib.rs::a34_implib_04_first_linker_member_lists_imp_slot_before_thunk | fixed |
| A34-IMPLIB-05 | Archive index lists a symbol once per member defining it (`f5` + `f5 EXPORTAS x4`, CONST + DATA of one name); LLVM enters each name once, for the first member | wrong-output (low; link.exe's binary search may bind the wrong member) | crates/bald-pe-implib/src/lib.rs `write_import_library` | crates/bald-pe-implib/tests/audit34_implib.rs::a34_implib_05_archive_index_names_each_symbol_once | fixed |
| A34-IMPLIB-06 | `.def` `name==import CONSTANT` gets a bare `name -> import` weak alias too (llvm adds it only for IMPORT_CODE), so `name` binds to the code import's thunk | wrong-output | crates/bald-pe-implib/src/lib.rs `import_members` (renamed loop) | crates/bald-pe-implib/tests/audit34_implib.rs::a34_implib_06_constant_import_name_alias_has_no_bare_alias | verified on 2026-11-09 |
| A34-IMPLIB-07 | Incremental (`/debug`) relink rewrites an unchanged import library; lld-link (like link.exe) replaces it only when its bytes change, keeping its mtime | wrong-output (build behavior: dependents relink) | crates/bald-pe-driver-finish/src/lib.rs (`out_implib` write) | crates/bald/tests/audit34_implib.rs::a34_implib_07_incremental_relink_keeps_an_unchanged_import_library | verified on 2026-11-09 |

Selected latest-hundred findings were revalidated on 2026-11-09 against the
integrated debug binary. See [the frozen inventory](latest100-2026-11-09.md)
for scope; existing source repairs are inherited rather than claimed as new.
