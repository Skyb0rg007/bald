# Audit 34 round 4 — lld-link option semantics (LLDLINKOPTS)

The effect of lld-link options and directives on the image, compared with
LLD 23.1.1's lld-link (`target/reference-lld/*/lld-link`) on small x86-64
(and some i386/AArch64) inputs: llvm-readobj headers, imports, exports, load
config, base relocations and sections, plus llvm-objdump disassembly and
section contents of both images.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-LLDLINKOPTS-01 | lld-link images carry GNU/link.exe's 64-byte DOS program (`mode.\r\r\n$`, e_lfanew 0x80); LLD writes its 56-byte one (`mode.$\0\0`, e_lfanew/e_cblp 0x78) | wrong-output (header bytes) | crates/bald-pe-write-headers/src/lib.rs `DOS_STUB`/`pe_offset` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_01_lld_link_writes_lld_dos_program | verified on 2026-11-09 |
| A34-LLDLINKOPTS-02 | `/guard:cf` aligns every executable input section to 16; LLD raises only address-taken (gfid table) chunks to 16 | wrong-output (code layout) | crates/bald-pe-section-placement/src/lib.rs `place` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_02_guard_cf_aligns_only_address_taken_chunks | verified on 2026-11-09 |
| A34-LLDLINKOPTS-03 | CFG tables are reserved at their unresolved, undeduplicated size: zero-filled tails in `.rdata`, and a 4-byte `.rdata` when nothing resolves (LLD: exact tables, none when empty) | wrong-output (layout, extra section) | crates/bald-pe-security/src/lib.rs (reservation before `Security::resolve`) | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_03_guard_tables_take_only_resolved_entries | verified on 2026-11-09 |
| A34-LLDLINKOPTS-04 | Linker-generated `.rdata`/`.text` content is placed after every merged section: the debug directory, CodeView record and CFG tables (LLD: before `mergeSections` appends merges) and the import tables (LLD: `.idata` merged at its source-name position, e.g. `.foo`, `.idata`, `.xdata`, `.zzz`); also import thunks vs code merged into `.text` | wrong-output (layout) | bald-pe-write-prepare synthetic reservations (`reserve_rdata` / `add_idata_section` append after the merged inputs) | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_04_merged_sections_follow_linker_chunks | verified on 2026-11-09 |
| A34-LLDLINKOPTS-05 | Generated manifest (`/manifest` file and `/manifest:embed` resource) is one compact line with double-quoted UAC values; LLD writes `createDefaultXml()`'s indented text verbatim | wrong-output (manifest bytes) | crates/bald-pe-resources/src/resources.rs `default_manifest` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_05_generated_manifest_is_lld_default_xml | verified on 2026-11-09 |
| A34-LLDLINKOPTS-06 | In-process `.res` conversion writes the resource directory tables depth first; LLD (WindowsResourceCOFFWriter) writes them breadth first | wrong-output (resource layout) | crates/bald-pe-resources/src/resources/coff.rs `object` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_06_resource_directories_are_breadth_first | verified on 2026-11-09 |
| A34-LLDLINKOPTS-07 | In-process `.res`/manifest conversion puts resource data right after the tree, unpadded; LLD's `.rsrc$02` starts 16-aligned and pads each blob to 8 (`.rsrc` 0x60 vs 0x68 for one RCDATA) | wrong-output (resource layout) | crates/bald-pe-resources/src/resources/coff.rs `object`, resources.rs `manifest_object` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_07_resource_data_is_16_aligned_and_8_padded | verified on 2026-11-09 |
| A34-LLDLINKOPTS-08 | lld-link export table puts the DLL name after the export names (GNU order); LLD puts it right after the export directory | wrong-output (export table layout) | bald-pe-write-exports (export table builder) | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_08_export_dll_name_follows_the_directory | verified on 2026-11-09 |
| A34-LLDLINKOPTS-09 | `/pdbaltpath:%_pdb%` (any case) is substituted but also warned about as an unsupported variable; LLD matches the names case-insensitively | wrong-output (spurious warning) | crates/bald-pe-option-warnings/src/lib.rs `collect` | crates/bald-pe-option-warnings/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_09_pdbaltpath_variables_are_case_insensitive | verified on 2026-11-09 |
| A34-LLDLINKOPTS-10 | `/order:@file` keeps `#` comment lines as symbols (spurious LNK4037 warnings); LLD's `args::getLines` drops them | wrong-output (spurious warning) | crates/bald-args-pe-options/src/lld.rs `handle` ("order") | crates/bald-args-pe-options/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_10_order_file_comment_lines_are_skipped | verified on 2026-11-09 |
| A34-LLDLINKOPTS-11 | Import thunks: x64 packed 6 bytes apart (LLD: each 16-aligned), ARM64/i386 blocks start 16-aligned (LLD: 4 / 1), and `/guard:cf` or `/functionpadmin` pad after the last thunk | wrong-output (code layout) | crates/bald-pe-write-prepare/src/synthetics.rs (thunk block alignment), lib.rs `prepare_timed` (`thunk_size`) | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_11_import_thunks_take_lld_alignment | verified on 2026-11-09 |
| A34-LLDLINKOPTS-12 | Image COFF string table (`/debug:dwarf`, MinGW) lists symbol names before long section names; LLD (and GNU ld 2.42) put the section names first | wrong-output (string table layout) | crates/bald-pe-coff-symtab/src/lib.rs `append` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_12_section_names_lead_the_string_table | verified on 2026-11-09 |
| A34-LLDLINKOPTS-13 | A `.drectve` `/entry:` overridden by the command line (or a later `/entry`) is dropped; LLD still adds it as a GC root, pulling the archive member that defines it (and failing when nothing does) | wrong-output (archive member missing / invalid link accepted) | crates/bald-pe-driver-directives/src/lib.rs `image_settings` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_13_directive_entry_is_a_root_even_when_overridden | verified on 2026-11-09 |
| A34-LLDLINKOPTS-14 | x64 `/delayload` code: bald's own `__tailMerge_<dll>` (`sub rsp,88h`, its unwind info) placed before the `__imp_load_` thunks, which are 16-aligned; LLD 23 writes `tailMergeX64` (`mov [rsp+8],rcx ... sub rsp,68h`) after the unaligned 12-byte load thunks | wrong-output (code bytes, layout) | crates/bald-pe-import/src/delay.rs (x64 tail merge and chunk order) | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_14_delay_load_code_is_lld_tail_merge | verified on 2026-11-09 |
| A34-LLDLINKOPTS-15 | i386 `/delayload`: module handle and IAT/name-table terminators are 4 bytes; LLD makes them `NullChunk(8)` on every machine (IAT 0x3008 vs 0x3004) | wrong-output (delay-import layout) | crates/bald-pe-import/src/delay.rs (PE32 slot sizes) | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_15_i386_delay_handles_and_terminators_are_8_bytes | verified on 2026-11-09 |
| A34-LLDLINKOPTS-16 | ARM64 `/delayload` adds a `.pdata` record (and unwind data) for the tail-merge helper; LLD 23 writes none for ARM64 | wrong-output (extra section) | crates/bald-pe-import/src/delay.rs (`unwind_size`/`pdata`) | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_16_arm64_delay_helper_has_no_pdata | verified on 2026-11-09 |
| A34-LLDLINKOPTS-17 | `/OPT:ICF` never folds read-only COMDAT data; LLD folds any non-writable section no `.llvm_addrsig` entry names (`!keepUnique`), so equal `.rdata` COMDATs share one copy | wrong-output (identical data not folded) | crates/bald-pe-icf-candidates/src/lib.rs `eligible` | crates/bald/tests/audit34_lldlinkopts.rs::a34_lldlinkopts_17_icf_folds_read_only_data_without_address_significance | verified on 2026-11-09 |

The table's behavior descriptions record the original audit witnesses. Source
repairs for 01–08 and 11–17 are already on the fetched main at `8c40fd26bf`,
principally in `43e59f5ed1`, `24970e1461` and `16f0d40d95`. Tests 01–08 and
11–17 need clang/llvm-mc/llvm-readobj/llvm-lib (skipped otherwise); 09 and 10
are unit tests in their crates. A fresh revalidation was queued on 2026-11-09;
its results must be checked before treating these source repairs as qualified.

## Checked and matching LLD 23

Header options: `/version`, `/osversion`, `/subsystem` (all names, versions,
errors), `/heap`, `/stack`, `/base` (rounding, `@file` refusal), `/filealign`,
`/align` (warning), `/fixed`, `/dynamicbase:no`, `/highentropyva:no`,
`/largeaddressaware:no` (x64, i386, ARM64 refusals), `/release` checksums,
`/swaprun`, `/driver[:wdm|:uponly]`, `/appcontainer`, `/integritycheck`,
`/cetcompat`, `/tsaware`, `/nxcompat`, `/noentry`, `/dll` defaults and entry
inference (incl. main/wmain/WinMain/wWinMain), `/stub` (sizes, signature
checks, e_lfanew), `/timestamp`, `/Brepro` placement of the repro entry,
`/pdbaltpath` substitutions. Section options: `/merge` chains, cycles,
`.rsrc`/`.reloc` refusals, user merges in name order, `/section` attribute
letters and errors. Symbol options: `/include`, `/includeoptional`,
`/alternatename` precedence (weak externals, archives, conflicts), `/force`,
`/force:multiple`, `/force:unresolved`, `/wrap`, `/export` on undefined,
`/failifmismatch` (directives, archives, command line), `/aligncomm`.
Library search: `/defaultlib`/`/nodefaultlib` ordering on the command line and
in `.drectve`, `/libpath` order, `LIB` (`;`-separated), case sensitivity,
`/wholearchive[:lib]`. Ordering: `/order` (COMDAT-only, `$` groups, missing
symbols), `/call-graph-ordering-file`, `.llvm.call-graph-profile`,
`/call-graph-profile-sort:no`, `/print-symbol-order`. `/opt:ref`/`noref`/
`icf`/`noicf`/`safeicf` on functions, `/guard:cf,longjmp,ehcont` flags and
table contents, `/dependentloadflag`, `/functionpadmin` on inputs (x64 hot
patch objects, ARM64), `.drectve` option allow/deny list, `/thinlto-index-only`,
`/thinlto-emit-imports-files`, `/thinlto-prefix-replace`,
`/thinlto-object-suffix-replace`, `/lldsavetemps`, `/lldemit`, `/lldmap`,
`/map` (apart from A34-LLDLINKOPTS-11 addresses), `/safeseh` on i386.

Not filed: lld-link's clock timestamp and debug-directory stamps (bald
defaults to zero, documented); the CodeView GUID scheme (content hash,
documented); tail merging (`/opt:lldtailmerge`, documented as not done);
missing diagnostics only (`/call-graph-ordering-file` "no such symbol",
`.drectve` `/aligncomm` "not found", `_load_config_used` misalignment and
"not set correctly" warnings, `/merge` "already merged" warning);
`/wholearchive` of an llvm-lib import library (LLD writes an empty import
descriptor); an exe's NONAME-only export table (LLD points the ordinal table
past `.rdata`). SizeOfHeaders over-estimates are A34-PEGNU-23; `/lldmingw`
constructor lists and pseudo-relocation list are A34-PEGNU-07/08.

Selected latest-hundred findings were revalidated on 2026-11-09 against the
integrated debug binary. See [the frozen inventory](latest100-2026-11-09.md)
for scope; existing source repairs are inherited rather than claimed as new.
