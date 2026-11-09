# Audit 34 (round 3): PEGNU

GNU ld PE personality (`-m i386pep` / `-m i386pe`, MinGW driver names) and,
where relevant, the ld.lld MinGW driver, compared against GNU ld 2.42
(`x86_64-w64-mingw32-ld` / `i686-w64-mingw32-ld`, binutils 2.41.90.20240122)
and LLD 23. Tests: crates/bald/tests/audit34_pegnu.rs (need the MinGW
binutils `as`/`dlltool`; skipped otherwise).

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-PEGNU-01 | GNU default layout puts `__CTOR_LIST__`/`__DTOR_LIST__` and `.ctors`/`.dtors` in `.rdata`; GNU's script builds them at the end of `.text` (which then carries CNT_INITIALIZED_DATA) | wrong-output | crates/bald-pe-write-link/src/lib.rs (`gnu_default_layout` deferred merges) | gnu_pe_constructor_lists_end_text | failing |
| A34-PEGNU-02 | i386pep `.idata` lacks the script's `ALIGN(8)` after the descriptor terminator: ILT/IAT 4 mod 8 | wrong-output | crates/bald-pe-section-order/src/lib.rs `order` / bald-pe-section-placement | gnu_pep_import_lookup_table_is_8_aligned | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-03 | `.idata$6`/`.idata$7` keep load order instead of GNU `SORT(*)` / LLD `fixGnuImportChunks` member order (hint/names and DLL names out of ILT order; both GNU and ld.lld drivers) | wrong-output | crates/bald-pe-section-order/src/lib.rs `order` (`grouped_import`) | gnu_import_hint_names_and_dll_names_follow_member_order | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-04 | GNU `.idata` written read-only (GNU: 0xC0000040 from its writable inputs) | wrong-output | crates/bald-pe-write-link/src/lib.rs GNU characteristics table | gnu_pe_idata_is_writable | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-05 | GNU Import Directory covers only the descriptors (GNU: the whole `.idata`), and no `.idata` terminator is emitted for import-free images | wrong-output | crates/bald-pe-image-metadata/src/metadata.rs `import_directories`, crates/bald-pe-import/src/lib.rs `plan_inner` | gnu_pe_import_directory_spans_idata | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-06 | GNU mode sorts a short-import DLL's entries by symbol (LLD's rule); GNU keeps archive order (`SORT(*)` by member name, all equal) | wrong-output | crates/bald-pe-import/src/lib.rs `group` | gnu_short_imports_keep_archive_order | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-07 | ld.lld MinGW synthesizes `__CTOR_LIST__`/`__DTOR_LIST__` only when referenced; LLD always emits both in `.rdata` | wrong-output | crates/bald-pe-write-symbols/src/symbols.rs `ctor_needed`/`dtor_needed` | ld_lld_mingw_always_emits_constructor_lists | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-08 | ld.lld MinGW reserves a 1-byte empty pseudo-relocation list (LLD: zero bytes, so `__CTOR_LIST__` = list start) | wrong-output | crates/bald-pe-image-relocations/src/pseudo_reloc.rs `reserve` | ld_lld_mingw_empty_pseudo_reloc_list_takes_no_space | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-09 | GNU `--out-implib` omits `__nm_<sym>` for DATA exports; GNU ld's v1 auto-import against it fails ("undefined reference") | wrong-output | crates/bald-pe-implib/src/compat.rs | gnu_out_implib_names_data_exports_for_auto_import | fixed (inherited repair `c076b27a0d`; verified 2026-11-09) |
| A34-PEGNU-10 | GNU `--out-implib` names `_head_<stem>_iname`/`<stem>_iname` (GNU: whole DLL name, `_head_x_dll`, i386 underscore); two DLLs sharing a stem (x.dll, x.ocx) collide and the second DLL's imports vanish | wrong-output (runtime) | crates/bald-pe-implib/src/descriptor.rs `members`/`descriptor_name` | gnu_out_implib_symbols_name_the_whole_dll | fixed (inherited repair `c076b27a0d`; verified 2026-11-09) |
| A34-PEGNU-11 | GNU auto-export uses LLD's exclusion lists (exports `cygwin_crt0`/`cygwin_premain*`/`_IMPORT_DESCRIPTOR_*`/`.weak.*` on i386, hides `DllEntryPoint@12` and i386 `__nm_x`) | wrong-output | crates/bald-pe-auto-export (exclusions.tsv, `default_allows_for`) | gnu_auto_export_uses_gnu_exclusions, gnu_auto_export_library_filter_is_gnus (library/object lists: GNU exports libwinpthread/libc++/crt2u.o, hides libstdc++.dll.a) | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-12 | GNU `.CRT` sorts every `$` group by name; GNU's script places XC, XI, XL, XP, XT first and other groups (`.CRT$XD*`) after | wrong-output | GNU `.CRT` grouping (bald-pe-section-discovery / bald-pe-section-order) | gnu_pe_crt_groups_follow_the_default_script, gnu_pe_tls_aaa_opens_the_template (`.tls$AAA` must open `.tls`) | fixed (inherited repair `dedf037007`; verified 2026-11-09) |
| A34-PEGNU-13 | GNU mode writes the `.tls` alignment into the TLS directory Characteristics (LLD's `fixTlsAlignment`; GNU leaves the object's 0) | wrong-output | crates/bald-pe-image-metadata/src/metadata.rs `tls`/`set_tls_alignment` | gnu_pe_tls_directory_characteristics_are_left_alone | failing |
| A34-PEGNU-14 | i386pe keeps import-member jump stubs referenced only through `__imp_` (GNU pe.em excludes them) | wrong-output | GNU import member placement (bald-pe-section-discovery / bald-pe-section-gc) | gnu_i386pe_drops_unreferenced_import_stubs | failing |
| A34-PEGNU-15 | i386pe accepts pep-only `--high-entropy-va`, i386pep accepts pe-only `--large-address-aware` (GNU: unrecognized option) | wrong-output (invalid command accepted) | crates/bald-args-pe-gnu | gnu_pe_emulations_reject_each_others_options | failing |
| A34-PEGNU-16 | GNU `--output-def` text: 2-space indent, `fwd=target`, `NONAME PRIVATE` order (GNU: 4 spaces, `fwd = target`, `PRIVATE CONSTANT NONAME DATA`) | wrong-output | crates/bald-pe-implib/src/lib.rs `definition_file` | gnu_output_def_matches_gnu_text | failing |
| A34-PEGNU-17 | i386 `--compat-implib` names `___imp__cfun` (decorated); GNU `___imp_` + C name: `___imp_cfun`, `___imp_@ffun@8` | wrong-output | crates/bald-pe-implib/src/compat.rs `members` | crates/bald-pe-implib/tests/audit34_pegnu_implib.rs::i386_compat_implib_symbols_name_the_c_symbol | fixed |
| A34-PEGNU-18 | GNU as `.gnu.linkonce.*` COMDAT section with no external symbol rejected ("no external leader symbol"); GNU ld and LLD 23 link it | wrong-output (valid input rejected) | crates/bald-pe-comdat/src/lib.rs | gnu_linkonce_section_without_symbol_links | failing |
| A34-PEGNU-19 | GNU default layout sorts `.text.*` (`.text.startup`, `.text.unlikely`) by name and puts `.data2` after `.data$*`; GNU keeps `.text.*` input order and `.data2` before the `$` groups | wrong-output | crates/bald-pe-section-discovery/src/lib.rs `gnu_placement` | gnu_pe_elf_style_text_and_data2_keep_script_order | failing |
| A34-PEGNU-20 | `.init`, `.fini`, `.glue_7`, `.glue_7t`, `.data_cygwin_nocopy` become their own output sections; GNU's script puts them in `.text` / `.data` | wrong-output | crates/bald-pe-section-discovery/src/lib.rs `gnu_placement` | gnu_pe_init_fini_glue_and_nocopy_join_text_and_data | failing |
| A34-PEGNU-21 | GNU mode sorts `.xdata$*` by name; GNU `KEEP(*(.xdata*))` keeps input order | wrong-output | GNU `$` grouping (bald-pe-section-discovery `discover` / bald-pe-section-order `order`) | gnu_pe_xdata_keeps_input_order | failing |
| A34-PEGNU-22 | Auto-import images lack GNU's `_ertr` reference: an RVA of `_pei386_runtime_relocator` (8/4 bytes) opening `.rdata` before the pseudo-relocation list | wrong-output | crates/bald-pe-image-relocations/src/pseudo_reloc.rs `reserve` | gnu_pe_auto_import_references_the_runtime_relocator | failing |
| A34-PEGNU-23 | LLD-personality SizeOfHeaders over-estimated (ld.lld MinGW and lld-link: 15/14 output sections, LLD 0x400, bald 0x600; all file offsets shift); distinct from the fixed under-count A34-PE-08 | wrong-output | crates/bald-pe-image-layout/src/layout.rs `section_count`/`nsec_hint` | ld_lld_mingw_header_size_counts_lld_sections | failing |

## Checked and matching GNU ld 2.42

Image headers (image base exe/dll and 32/64-bit, `--enable-auto-image-base[=N]`
hashing, dynamicbase/high-entropy-va/nxcompat/large-address-aware defaults and
switches, `--subsystem X:M.N`, OS/image/subsystem versions, file/section
alignment, heap/stack), `-e` defaults by subsystem and `--dll`, i386 entry
decoration and stdcall fixup (`--enable/--disable-stdcall-fixup`, fastcall),
`--kill-at`/`--add-stdcall-alias` export tables, `.drectve -export:` with
`DATA`/`PRIVATE`/aliases, `.def` ordinals/NONAME/forwarders, `--exclude-symbols`,
`--exclude-libs`, `--exclude-all-symbols`, `--exclude-modules-for-implib`,
C++ `--export-all-symbols` lists (shared and static libstdc++), v2 pseudo-
relocation list entries (x86-64 and i686), `--disable-auto-import` /
`--disable-runtime-pseudo-reloc` diagnostics, script symbols (`__data_start__`,
`___crt_x*`, `___tls_*`, `__image_base__`, `__dll_characteristics__`, ...),
direct DLL linking, dlltool `-y` delay libraries, and wine runs of C, TLS
callbacks, constructor priorities and C++ exceptions on both targets.

Not filed: GNU's import hints are ordinals (bald writes the name-table index
the spec asks for); GNU's merged `.rsrc` keeps the inputs' total size; with
section alignment below a page GNU lets file offsets fall behind RVAs after
`.bss` (bald keeps them equal, as Windows requires); v1 pseudo-relocations are
documented as unsupported. One ld.lld MinGW input-order difference (crtend.o's
sections after every archive member in LLD 23, right after the main object in
bald, for a full mingw-w64 CRT link) did not reduce to a small case.

Selected findings were also verified by the latest-hundred campaign; see
[the frozen inventory](latest100-2026-11-09.md). Concurrent campaign qualification
above remains intact.
