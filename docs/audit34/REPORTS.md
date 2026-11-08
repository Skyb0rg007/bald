# Audit 34 (round 2) — link maps and other textual reports

Checked against GNU ld 2.42 and LLD 23 (`target/reference-lld`), and
against the binary bald wrote (`nm`, `readelf`). Every test in
`crates/bald/tests/audit34_reports.rs` passes when its `ld`/`ld.lld` symlinks point at those
reference linkers instead of bald.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-REPORTS-01 | GNU `-Map` omits SHF_MERGE and `.eh_frame` input sections, and the symbols defined in merged sections (`k1`, `k2` in `.rodata.cst8`) | wrong-output | crates/bald-elf-map/src/gnu.rs:render (skips `MERGE_SEC`/`EH_FRAME_SEC` placements) | crates/bald/tests/audit34_reports.rs::gnu_map_lists_merged_and_eh_frame_inputs_and_their_symbols | failing |
| A34-REPORTS-02 | ld.lld `-Map` omits COMMON rows and common symbols | wrong-output | crates/bald-elf-map/src/lld.rs:render/symbols (only `Definition::Section`) | crates/bald/tests/audit34_reports.rs::lld_map_lists_common_symbols | failing |
| A34-REPORTS-03 | GNU and ld.lld `-Map` omit copy-relocated symbols and their `.dynbss` / `<internal>:(.bss)` space | wrong-output | crates/bald-elf-map/src/{gnu,lld}.rs (`Definition::Dynamic` skipped) | crates/bald/tests/audit34_reports.rs::maps_list_copy_relocated_symbols | failing |
| A34-REPORTS-04 | ld.lld `-Map` lists ICF-folded sections as placed rows at the kept copy's address | wrong-output | crates/bald-elf-map/src/lld.rs:render (also gnu.rs) | crates/bald/tests/audit34_reports.rs::lld_map_does_not_place_icf_folded_sections | failing |
| A34-REPORTS-05 | ld.lld `-Map` prints TLS symbols' virtual addresses; LLD prints the TLS offset (`st_value`) | wrong-output (low) | crates/bald-elf-map/src/lld.rs:symbols | crates/bald/tests/audit34_reports.rs::lld_map_prints_tls_symbols_as_tls_offsets | failing |
| A34-REPORTS-06 | ld.lld `-Map` omits linker-script symbol assignments (`_etext = .`) | wrong-output | crates/bald-elf-map/src/lld.rs:render | crates/bald/tests/audit34_reports.rs::lld_map_lists_script_symbol_assignments | failing |
| A34-REPORTS-07 | ld.lld `-Map` shows `.eh_frame` as one `<internal>` row instead of each object's contribution | wrong-output (low) | crates/bald-elf-map/src/lld.rs:render | crates/bald/tests/audit34_reports.rs::lld_map_lists_eh_frame_contributions | failing |
| A34-REPORTS-08 | `--print-gc-sections` never reports collected common symbols (GNU `'COMMON' in file`, LLD `(COMMON)`) | wrong-output | crates/bald-gc-state/src/report.rs:collected_sections | crates/bald/tests/audit34_reports.rs::print_gc_sections_reports_collected_commons | failing |
| A34-REPORTS-09 | GNU `--print-gc-sections` reports empty sections (`.text`, `.data`, `.bss`); GNU's `elf_gc_sweep` requires `size != 0` | wrong-output (low) | crates/bald-gc-state/src/report.rs:collected_sections | crates/bald/tests/audit34_reports.rs::gnu_print_gc_sections_skips_empty_sections (unit: crates/bald-gc-state/tests/audit34.rs::gnu_report_skips_empty_collected_sections) | fixed |
| A34-REPORTS-10 | ld.lld `--why-live` never matches local symbols | wrong-output | crates/bald-gc-why-live/src/lib.rs:why_live (iterates `resolution.globals` only) | crates/bald/tests/audit34_reports.rs::lld_why_live_matches_local_symbols | failing |
| A34-REPORTS-11 | `-t` omits a `-l` result that names a DSO already given by path (`m.o liby.so -L. -ly` lacks `./liby.so`) | wrong-output (low) | `-t` trace in input loading | crates/bald/tests/audit34_reports.rs::trace_names_a_dash_l_library_already_given_by_path | failing |
| A34-REPORTS-12 | GNU `-Map` archive section labels a member extracted for `-u`/`-e`/`EXTERN` with a referrer `--undefined` (GNU names no file: `libe.a(e2.o)                  (f1)`) | wrong-output (low) | crates/bald-elf-reports/src/lib.rs:render_archive_members | crates/bald-elf-reports/tests/audit34.rs::gnu_archive_section_names_no_file_for_command_line_references | fixed |
| A34-REPORTS-13 | GNU and ld.lld `-Map` print mangled names (`_Z3bari`); both references demangle map symbols by default (`bar(int)`) | wrong-output (low) | crates/bald-elf-map/src/lib.rs:render_map (no demangle setting) | crates/bald/tests/audit34_reports.rs::maps_demangle_symbol_names_by_default | failing |
| A34-REPORTS-14 | ld64.lld `-map` attributes common symbols to `[  0] linker synthesized` instead of their object | wrong-output (low) | crates/bald-macho-map/src/lib.rs:render_map (file index 0 for `common_syms`) | crates/bald/tests/audit34_reports.rs::macho_map_attributes_commons_to_their_object | failing |
