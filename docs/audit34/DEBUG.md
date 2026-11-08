# Audit 34 — debug-info and metadata outputs

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-DEBUG-01 | `--debug-names`: a name defined only by skipped type-unit entries is written with an empty entry list (`llvm-dwarfdump --verify`: "Name ... is not associated with any entries"); incomplete F1789 repair | wrong-output | crates/bald-output-debug-names/src/read.rs:unit (name registered before entries) | crates/bald-output-debug-names/tests/audit34_debug.rs::type_unit_only_names_are_not_emitted_with_empty_entry_lists | fixed |
| A34-DEBUG-02 | `--gdb-index`: `DW_RLE_offset_pair` after a base whose section was discarded (tombstone 0) is indexed as `[start, end)` near address 0 (LLD drops it) | wrong-output | crates/bald-output-gdb-units/src/lib.rs:read_rnglists | crates/bald-output-gdb-units/tests/audit34_debug.rs::offset_pairs_from_a_zero_tombstoned_base_are_not_indexed | failing |
| A34-DEBUG-03 | GNU mode `--compress-debug-sections`: compressed sections keep `sh_addralign` 1 and an unaligned file offset; GNU ld gives them the Chdr alignment (8 for ELF64, 4 for ELF32) | wrong-output (low) | crates/bald-output-build/src/lib.rs:compress_sections/apply_compressed_sections | crates/bald/tests/audit34_debug.rs::gnu_compressed_debug_sections_take_the_compression_header_alignment | failing |
