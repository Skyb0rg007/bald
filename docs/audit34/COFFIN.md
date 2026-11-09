# Audit 34 round 5 — unusual COFF input constructs (COFFIN)

How lld-link (and the `ld.lld` MinGW driver) read unusual COFF input
constructs, compared with LLD 23.1.1 (`target/reference-lld/*/lld-link`,
`ld.lld -m i386pep`). Objects were written byte by byte (a Python COFF writer
during the audit; a Rust one in the tests), so every field could be set.
Tests in crates/bald/tests/audit34_coffin.rs pass when the test binary is run
with `CARGO_BIN_EXE_bald` pointing at a wrapper for the reference lld-link.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-COFFIN-01 | Conflicting weak-external fallbacks are excused by a strong definition read *later*; LLD reports the duplicate when the second weak alias is read while the symbol is still undefined (`w1 w2 def` rejected, `w1 def w2` linked) | wrong-output (invalid link accepted) | crates/bald-pe-write-symbols/src/symbols.rs `duplicate_weak_definitions` | crates/bald/tests/audit34_coffin.rs::a34_coffin_01_duplicate_weak_aliases_conflict_before_a_later_definition | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-02 | Common symbols get one block per name at the first occurrence; LLD keeps a chunk for every common that prevailed when its object was read, in input order (x(8) then x(16): x at 0x2010, y at 0x2020 in LLD) | wrong-output (data layout) | crates/bald-pe-write-symbols/src/symbols.rs `collect_commons` | crates/bald/tests/audit34_coffin.rs::a34_coffin_02_commons_keep_each_chunk_that_once_prevailed | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-03 | lld-link `SizeOfInitializedData` filed by first content flag: code sections flagged CNT_INITIALIZED_DATA not counted, flagless sections counted (LLD: exactly the sections with CNT_INITIALIZED_DATA) | wrong-output (header field) | crates/bald-pe-write-headers/src/lib.rs `write_headers_inner` | crates/bald-pe-write-headers/tests/audit34_coffin.rs::a34_coffin_03_lld_initialized_data_size_follows_the_section_flag | fixed |
| A34-COFFIN-04 | An input alignment above the section alignment (`IMAGE_SCN_ALIGN_8192BYTES`) moves the output section's RVA; LLD aligns sections to SectionAlignment only and chunks relative to the section start | wrong-output (layout) | crates/bald-pe-image-layout/src/layout.rs `layout` (`sect_align.max(section.align)`) | crates/bald/tests/audit34_coffin.rs::a34_coffin_04_large_input_alignment_does_not_move_the_section | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-05 | A relocation against an IMAGE_SYM_DEBUG (-2) external binds by name to another object's definition; LLD has no symbol for it ("relocation against symbol in discarded section") | wrong-output (invalid link accepted) | crates/bald-pe-resolve-target/src/lib.rs `resolve_target` | crates/bald/tests/audit34_coffin.rs::a34_coffin_05_debug_section_symbols_do_not_bind_by_name (also MinGW: LLD links with the field 0, bald binds or fails "undefined symbol") | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-06 | Image COFF symbol table storage-class filter: STATIC function symbols with a function aux record (GNU as `.scl 3; .type 32`) written, FUNCTION-class `.bf`/`.ef` and local absolute symbols dropped; LLD skips every STATIC-with-aux (section definition), LABEL and `@feat.00`/`@comp.id`, keeps the rest | wrong-output (symbol table) | crates/bald-pe-coff-symtab/src/lib.rs `symbols` | crates/bald/tests/audit34_coffin.rs::a34_coffin_06_image_symbol_table_takes_lld_storage_classes | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-07 | Weak alias chains followed through an anti-dependency alias (`a` ALIAS -> `b` ANTI_DEPENDENCY -> `c`); LLD stops there and `a` is undefined | wrong-output (invalid link accepted) | crates/bald-pe-resolve-target/src/lib.rs `resolve_name`, crates/bald-pe-weak/src/lib.rs `Selection` | crates/bald/tests/audit34_coffin.rs::a34_coffin_07_weak_chains_stop_at_anti_dependencies | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-08 | A weak external whose name also has a strong definition is written twice to the image symbol table (`main d1 a a`) | wrong-output (symbol table) | crates/bald-pe-coff-symtab/src/lib.rs `symbols` (`weak_symbols`) | crates/bald/tests/audit34_coffin.rs::a34_coffin_08_weak_name_with_a_definition_is_written_once | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-09 | Image COFF symbol table order: LLD writes each resolved symbol where the first object naming it (definition, reference or weak alias) lists it; bald at its definition, weak aliases in the sorted linker list (`main f g h` vs `main g h f`; most of a full MinGW CRT link's symtab differs) | wrong-output (symbol table order) | crates/bald-pe-coff-symtab/src/lib.rs `symbols` | crates/bald/tests/audit34_coffin.rs::a34_coffin_09_symbols_are_written_where_first_named | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-10 | Invalid `.gfids$y`/`.giats$y`/`.gljmp$y`/`.gehcont$y`/`.sxdata` entries (index past the table, aux record, size not a multiple of 4) reject the link; LLD skips them (warning) | wrong-output (valid link rejected) | crates/bald-pe-security/src/lib.rs `reserve` | crates/bald/tests/audit34_coffin.rs::a34_coffin_10_invalid_guard_and_safeseh_indices_are_ignored | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-11 | A merged section (`.bss` into `.data`, `/merge`) is appended as one block aligned to its largest member; LLD places each merged chunk at its own alignment (A=0x2010 B=0x2040 vs bald 0x2040/0x2080; also `/aligncomm` commons move `.bss`) | wrong-output (data layout) | crates/bald-pe-directory-merge/src/lib.rs (`align(target.size, source_align)`) | crates/bald/tests/audit34_coffin.rs::a34_coffin_11_merged_chunks_keep_their_own_alignment | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-12 | Initialized section with SizeOfRawData but PointerToRawData 0 rejected; LLD (and GNU ld 2.42) link it zero-filled; GNU as 2.41.90 emits such a `.data` for `.section .data,"bw"` plus `.data` contents, so both personalities reject real objects | wrong-output (valid link rejected) | crates/bald-coff/src/lib.rs `CoffObject::parse` | crates/bald/tests/audit34_coffin.rs::a34_coffin_12_initialized_section_without_file_data_is_zero_filled | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-13 | Every `.drectve` section of an object is applied; LLD keeps only the last one (lld-link and `ld.lld -m i386pep`) | wrong-output (directives, low) | crates/bald-coff/src/lib.rs `CoffObject::parse` (`append_section` per `.drectve`) | crates/bald/tests/audit34_coffin.rs::a34_coffin_13_only_the_last_directive_section_counts | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-14 | A resolved weak alias's image symbol takes the weak record's COFF type; LLD's alias is a copy of the target `Defined` and takes the target's (GCC `__attribute__((weak))` definitions: `weakf` type 0 in LLD, 0x20 in bald) | wrong-output (symbol table, low) | crates/bald-pe-coff-symtab/src/lib.rs `symbols` (`weak_symbols`) | crates/bald/tests/audit34_coffin.rs::a34_coffin_14_weak_alias_symbols_take_the_target_type | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-15 | Same-named sections with non-standard characteristics (`.text` code+initialized data, `.bss` with initialized data) form an output section kept at the well-known position; LLD keys well-known sections by name and flags and sorts the variant with the custom sections (`.rdata .text` vs bald `.text .rdata`) | wrong-output (layout) | crates/bald-pe-write-prepare/src/synthetics.rs `output_order_with_text` | crates/bald/tests/audit34_coffin.rs::a34_coffin_15_variant_flagged_standard_names_sort_with_custom_sections | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-16 | MinGW (`/lldmingw`, `ld.lld -m i386pep`): a relocation against a symbol in a dropped LNK_INFO section fails as "undefined symbol"; LLD MinGW ignores relocations against discarded symbols (field 0) | wrong-output (valid link rejected) | crates/bald-pe-resolve-target/src/lib.rs (dropped-section targets) | crates/bald/tests/audit34_coffin.rs::a34_coffin_16_mingw_ignores_relocations_against_dropped_info_sections | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-17 | Image symbol table panics ("attempt to subtract with overflow", coff-symtab lib.rs:297) for an object with an uninitialized `.data` before an initialized one (two `.data` outputs) under `ld.lld -m i386pep` / `lld-link /lldmingw /debug:dwarf` | crash | crates/bald-pe-coff-symtab/src/lib.rs `symbols` (`place`: `rva - base`) | crates/bald/tests/audit34_coffin.rs::a34_coffin_17_split_data_sections_do_not_crash_the_symbol_table | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-18 | GNU personality splits `.data` inputs with different content flags (uninitialized then initialized) into two `.data` output sections; GNU ld's `*(.data)` collects them into one (vs GNU ld 2.41.90; same script rule in 2.44) | wrong-output (layout) | crates/bald-pe-section-discovery/src/lib.rs `gnu_placement` | crates/bald/tests/audit34_coffin.rs::a34_coffin_18_gnu_collects_every_data_input_into_one_section | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-19 | GNU personality puts orphan (unscripted) sections in name order after `.rdata` (and `.bss` after them); GNU ld's `place_orphan` puts each after the section of its kind: `.text .zcode .data .adata .rdata .brdata .bss .cbss` (vs GNU ld 2.41.90) | wrong-output (layout) | crates/bald-pe-write-prepare/src/synthetics.rs `output_order_with_text` (GNU custom sections) | crates/bald/tests/audit34_coffin.rs::a34_coffin_19_gnu_orphans_follow_the_section_of_their_kind | fixed (baseline failed; final integrated regression passes) |
| A34-COFFIN-20 | ARM64: thunk islands reserved (and kept) for every short branch to an external symbol whose estimated image span exceeds its range (TBZ ±32 KiB, B.cond/CBZ ±1 MiB), even when it reaches its target; LLD adds thunks only for branches actually out of range (`.text` 0x14 vs 0x24 bytes) | wrong-output (code layout) | crates/bald-pe-range-thunks/src/lib.rs `sites`/`place` | crates/bald/tests/audit34_coffin.rs::a34_coffin_20_arm64_thunks_only_for_branches_out_of_range | fixed (baseline failed; final integrated regression passes) |

## Checked and matching LLD 23

Weak externals with each search characteristic (NOLIBRARY, LIBRARY, ALIAS,
ANTI_DEPENDENCY), with or without an archive defining the name (no member is
pulled; a member loaded for another reason wins), fallbacks that are local,
section symbols, absolute, common, undefined or in a losing COMDAT, chains,
cycles, same-object `anti`/`reg` pairs; commons from archives and against
archive definitions, size-derived alignment cap 32, `/align`; absolute
symbols under ADDR64/ADDR32/ADDR32NB/REL32/REL32_N/SECTION (SECREL refused)
on x64, i386 and ARM64, and absolute duplicates; IMAGE_SCN_LNK_REMOVE,
LNK_INFO, LNK_NRELOC_OVFL (70,000 relocations), ALIGN_1..8192, no ALIGN bits
(16), NO_PAD, discardable code, mixed `.data` flags; bigobj with 70,000
sections (also inside an llvm-lib archive); `@feat.00` SafeSEH and guard
flags with `.sxdata`/`.gfids$y` (valid tables); `.drectve` quoting,
`/EXPORT:a=b`, ordinals, NONAME/PRIVATE/DATA, duplicates, `/INCLUDE`,
`/MERGE`, `/SECTION`, `/ALTERNATENAME`, `/DEFAULTLIB`, NUL/tab/newline
separators, UTF-8 BOM, non-LNK_INFO `.drectve`; COMDAT ANY/NODUPLICATES/
SAME_SIZE/EXACT_MATCH/LARGEST (equal and different sizes), associative
chains, assoc-to-non-COMDAT, self/cyclic assoc errors, static leaders;
long section names (`/n`, `/000n`, `//base64`), string-table size errors;
ARM64 PAGEBASE/PAGEOFFSET/SECREL_* /BRANCH*/REL32/ADDR*; SECREL/SECTION into
merged sections; unsupported relocation types.

Not filed (bald stricter than LLD on malformed input, or LLD wrong): LLD
segfaults on out-of-range relocation symbol indices and aux-less weak
externals (bald errors); associative COMDAT parents 0 or past the table, a
section name offset 0, an aux count past the table, and relocations past
the section end are accepted by LLD and rejected by bald; IMAGE_REL_AMD64/
ARM64_ABSOLUTE is an error in LLD 23 and ignored by bald (as the spec says);
ARM64 ADRP to a far absolute wraps in LLD; a relocation in an uninitialized
section gets a base relocation in LLD and nothing in bald. GNU ld 2.41.90
segfaults on weak-alias chains, so GNU weak semantics were not compared;
GNU common-symbol order follows BFD hash traversal and was not compared.
`crates/bald-pe-write-headers` `tests::writes_a_minimal_header` fails on main
independently of this audit (expects `PE\0\0` at 128).
