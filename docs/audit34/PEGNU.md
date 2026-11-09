# Audit 34 (round 3): PEGNU

GNU ld PE personality (`-m i386pep` / `-m i386pe`, MinGW driver names) and,
where relevant, the ld.lld MinGW driver, compared against GNU ld 2.42
(`x86_64-w64-mingw32-ld` / `i686-w64-mingw32-ld`, binutils 2.41.90.20240122)
and LLD 23. Tests: crates/bald/tests/audit34_pegnu.rs (need the MinGW
binutils `as`/`dlltool`; skipped otherwise).

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-PEGNU-01 | GNU default layout puts `__CTOR_LIST__`/`__DTOR_LIST__` and `.ctors`/`.dtors` in `.rdata`; GNU's script builds them at the end of `.text` (which then carries CNT_INITIALIZED_DATA) | wrong-output | crates/bald-pe-write-link/src/lib.rs (`gnu_default_layout` deferred merges) | gnu_pe_constructor_lists_end_text | failing |
| A34-PEGNU-02 | i386pep `.idata` lacks the script's `ALIGN(8)` after the descriptor terminator: ILT/IAT 4 mod 8 | wrong-output | crates/bald-pe-section-order/src/lib.rs `order` / bald-pe-section-placement | gnu_pep_import_lookup_table_is_8_aligned | failing |
| A34-PEGNU-03 | `.idata$6`/`.idata$7` keep load order instead of GNU `SORT(*)` / LLD `fixGnuImportChunks` member order (hint/names and DLL names out of ILT order; both GNU and ld.lld drivers) | wrong-output | crates/bald-pe-section-order/src/lib.rs `order` (`grouped_import`) | gnu_import_hint_names_and_dll_names_follow_member_order | failing |
| A34-PEGNU-04 | GNU `.idata` written read-only (GNU: 0xC0000040 from its writable inputs) | wrong-output | crates/bald-pe-write-link/src/lib.rs GNU characteristics table | gnu_pe_idata_is_writable | failing |
| A34-PEGNU-05 | GNU Import Directory covers only the descriptors (GNU: the whole `.idata`), and no `.idata` terminator is emitted for import-free images | wrong-output | crates/bald-pe-image-metadata/src/metadata.rs `import_directories`, crates/bald-pe-import/src/lib.rs `plan_inner` | gnu_pe_import_directory_spans_idata | failing |
| A34-PEGNU-06 | GNU mode sorts a short-import DLL's entries by symbol (LLD's rule); GNU keeps archive order (`SORT(*)` by member name, all equal) | wrong-output | crates/bald-pe-import/src/lib.rs `group` | gnu_short_imports_keep_archive_order | failing |
| A34-PEGNU-07 | ld.lld MinGW synthesizes `__CTOR_LIST__`/`__DTOR_LIST__` only when referenced; LLD always emits both in `.rdata` | wrong-output | crates/bald-pe-write-symbols/src/symbols.rs `ctor_needed`/`dtor_needed` | ld_lld_mingw_always_emits_constructor_lists | failing |
| A34-PEGNU-08 | ld.lld MinGW reserves a 1-byte empty pseudo-relocation list (LLD: zero bytes, so `__CTOR_LIST__` = list start) | wrong-output | crates/bald-pe-image-relocations/src/pseudo_reloc.rs `reserve` | ld_lld_mingw_empty_pseudo_reloc_list_takes_no_space | failing |
| A34-PEGNU-09 | GNU `--out-implib` omits `__nm_<sym>` for DATA exports; GNU ld's v1 auto-import against it fails ("undefined reference") | wrong-output | crates/bald-pe-implib/src/compat.rs | gnu_out_implib_names_data_exports_for_auto_import | failing |
| A34-PEGNU-10 | GNU `--out-implib` names `_head_<stem>_iname`/`<stem>_iname` (GNU: whole DLL name, `_head_x_dll`, i386 underscore); two DLLs sharing a stem (x.dll, x.ocx) collide and the second DLL's imports vanish | wrong-output (runtime) | crates/bald-pe-implib/src/descriptor.rs `members`/`descriptor_name` | gnu_out_implib_symbols_name_the_whole_dll | failing |
| A34-PEGNU-11 | GNU auto-export uses LLD's exclusion lists (exports `cygwin_crt0`/`cygwin_premain*`/`_IMPORT_DESCRIPTOR_*`/`.weak.*` on i386, hides `DllEntryPoint@12` and i386 `__nm_x`) | wrong-output | crates/bald-pe-auto-export (exclusions.tsv, `default_allows_for`) | gnu_auto_export_uses_gnu_exclusions | failing |
| A34-PEGNU-12 | GNU `.CRT` sorts every `$` group by name; GNU's script places XC, XI, XL, XP, XT first and other groups (`.CRT$XD*`) after | wrong-output | GNU `.CRT` grouping (bald-pe-section-discovery / bald-pe-section-order) | gnu_pe_crt_groups_follow_the_default_script | failing |
| A34-PEGNU-13 | GNU mode writes the `.tls` alignment into the TLS directory Characteristics (LLD's `fixTlsAlignment`; GNU leaves the object's 0) | wrong-output | crates/bald-pe-image-metadata/src/metadata.rs `tls`/`set_tls_alignment` | gnu_pe_tls_directory_characteristics_are_left_alone | failing |
| A34-PEGNU-14 | i386pe keeps import-member jump stubs referenced only through `__imp_` (GNU pe.em excludes them) | wrong-output | GNU import member placement (bald-pe-section-discovery / bald-pe-section-gc) | gnu_i386pe_drops_unreferenced_import_stubs | failing |
| A34-PEGNU-15 | i386pe accepts pep-only `--high-entropy-va`, i386pep accepts pe-only `--large-address-aware` (GNU: unrecognized option) | wrong-output (invalid command accepted) | crates/bald-args-pe-gnu | gnu_pe_emulations_reject_each_others_options | failing |
