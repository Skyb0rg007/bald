# Audit 34 — ld.lld option effects (LLDOPTS)

Round 4. Effect on the output of ELF options in bald's `ld.lld`
personality against LLD 23.1.1 (`target/reference-lld/*/ld.lld`), on small
llvm-mc/clang inputs. Areas owned by earlier ledgers (DIAG warnings/errors,
RELOCPACK packing, LAYOUT gc/icf/merge basics, REPORTS maps, LTO) are
excluded.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-LLDOPTS-01 | `--package-metadata=` (empty last value) writes an empty `.note.package`; LLD writes no note | wrong-output (low) | `crates/bald-args-package-metadata/src/lib.rs` `parse_package_metadata` | `crates/bald-args-package-metadata/tests/package_metadata.rs::a34_lldopts_01_lld_empty_value_requests_no_note` | fixed |
| A34-LLDOPTS-02 | `-r --package-metadata=JSON` writes `.note.package` into the relocatable object; LLD adds it to final links only (GNU ld keeps it, so ld.lld mode only) | wrong-output (low) | `crates/bald-layout-bin/src/lib.rs` (package note creation) | `crates/bald/tests/audit34_lldopts.rs::lld_relocatable_link_writes_no_package_note` | failing |
| A34-LLDOPTS-03 | `--reproduce` stores one file twice when two spellings reach it (`-L. -lz` → `./libz.a`, plus `libz.a`); LLD's TarWriter skips stored paths | wrong-output (low) | `crates/bald-reproduce/src/lib.rs` `write` (dedup on raw paths, before normalising) | `crates/bald/tests/audit34_lldopts.rs::lld_reproduce_stores_a_file_once` | failing |
| A34-LLDOPTS-04 | ld.lld mode synthesizes `STT_FILE` symbols (named after an object without one, plus an empty one before demoted hidden symbols); LLD copies input locals only (GNU rule leaking into ld.lld mode) | wrong-output (metadata) | `crates/bald-layout-assign-locals/src/lib.rs` (FILE record from `origin.file_names`) | `crates/bald/tests/audit34_lldopts.rs::lld_symtab_has_no_synthesized_file_symbols` | failing |
| A34-LLDOPTS-05 | `-z nocombreloc` still writes `DT_RELACOUNT` (and sorts); LLD writes it only under `-z combreloc` | wrong-output (metadata) | `crates/bald-output-dyn-tables/src/table.rs` | `crates/bald/tests/audit34_lldopts.rs::lld_nocombreloc_writes_no_relacount` | failing |
| A34-LLDOPTS-06 | x86-64 `.ltext` is placed right after `.text`, between small code and `.rodata`/`.data`; LLD ranks `.ltext` first so large code never pushes small data out of PC32 reach | link failure on large inputs | built-in ld.lld order (`crates/bald-layout-builtin-order` `key`/`sort_lld`) | `crates/bald/tests/audit34_lldopts.rs::lld_large_text_is_placed_before_small_sections` | failing |
| A34-LLDOPTS-07 | `-z lrodata-after-bss` is warned and ignored (documented); LLD 23 moves `.lrodata` after `.lbss` | wrong-output | `crates/bald-args-values` `handle_z`; built-in layout | `crates/bald/tests/audit34_lldopts.rs::lld_lrodata_after_bss_moves_lrodata_after_lbss` | failing |
| A34-LLDOPTS-08 | `--unique` merges two mergeable inputs (`.rodata.str1.1`) into one `.rodata`; LLD gives each its own output section | wrong-output (low) | `--unique` orphan binning (`crates/bald-layout-bin`) | `crates/bald/tests/audit34_lldopts.rs::lld_unique_keeps_mergeable_inputs_apart` | failing |
| A34-LLDOPTS-09 | LoongArch: an adjacent `GOT_PC_HI20`/`GOT_PC_LO12` pair against a non-preemptible symbol stays a GOT load without `R_LARCH_RELAX` markers or under `--no-relax`; LLD 23 rewrites it to `pcalau12i`+`addi.d` in both cases | wrong-output (extra GOT slot/load) | `crates/bald-reloc-scan-loongarch64/src/lib.rs` `relaxable_pair`/`relaxable_got_load` | `crates/bald/tests/audit34_lldopts.rs::lld_loongarch_got_pair_becomes_pc_relative_without_relaxation` | failing |
