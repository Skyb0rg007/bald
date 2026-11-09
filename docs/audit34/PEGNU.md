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
