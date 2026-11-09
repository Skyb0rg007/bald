# Audit 34 — output symbol values and attributes (SYMVAL)

Round 6. How bald decides `st_value`, `st_shndx`, `st_info`, `st_other` and
absolute-vs-relative classification of output symbols: linker-defined
symbols, `--defsym`, absolute input symbols, merge-section symbols,
COMMON, GC/ICF, local retention and `--emit-relocs` section symbols, in
both personalities. References: GNU ld 2.44 (x86-64/AArch64/RISC-V cross
builds; 2.42 checked where stated) and LLD 23.1.1
(`target/reference-lld/*/ld.lld`; LLD 18 where stated). Tests are in
`crates/bald/tests/audit34_symval.rs`.

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-SYMVAL-01 | ld.lld mode: demoted hidden/internal definitions lose their visibility in `.symtab` (`LOCAL DEFAULT`; LLD 23 keeps `LOCAL HIDDEN`/`INTERNAL`) unless some input has versioned globals; regression from 3e1eb466e3 (A34-ELFIN-04 repair) | wrong-output (low, metadata) | `crates/bald-layout-assign/src/lib.rs` (passes `versions`/`false` as the `lld` argument of `bald-layout-assign-records` `symtab_record_unless`) | `a34_symval_01_lld_demoted_hidden_symbols_keep_visibility` | fixed (verified on b788456d48) |
| A34-SYMVAL-02 | GNU mode: `__executable_start` is `SHN_ABS` in `.symtab` and, under `-pie -E`, in `.dynsym`; GNU 2.42/2.44 make it image-relative (first section's index, like `__ehdr_start`) | wrong-output (low, loader-visible `st_shndx`) | `crates/bald-layout-assign-values/src/lib.rs` `resolve_general` (only `__ehdr_start` takes the first allocated section) | `a34_symval_02_gnu_executable_start_is_image_relative` | failing |
| A34-SYMVAL-03 | ld.lld mode: `__executable_start`, `__dso_handle` and the init/fini/preinit array bounds are `GLOBAL DEFAULT` (and `ABS` when header-relative); LLD 23 `addOptionalRegular` makes them `STV_HIDDEN` (`LOCAL HIDDEN`), relative to the ELF header | wrong-output (low, metadata) | `crates/bald-layout-assign-values/src/lib.rs` `resolve_general` (`LinkerDefined` binding/visibility, `script_symbol_shndx`) | `a34_symval_03_lld_reserved_symbols_are_local_hidden_and_relative` | failing |
| A34-SYMVAL-04 | ld.lld mode static non-PIE without IRELATIVE: `__rela_iplt_start`/`__rela_iplt_end` are 0 (`ABS`); LLD 23 defines both at the ELF header (image base 0x200000) | wrong-output (low; equal bounds) | `crates/bald-layout-assign-values/src/lib.rs` `linker_value` (`rela_iplt_bounds` `(0, 0)`) | `a34_symval_04_lld_empty_rela_iplt_bounds_are_the_image_base` | failing |
| A34-SYMVAL-05 | GNU mode: `_edata`/`edata` are attributed to `.bss` and `__init_array_end` to the following section; GNU 2.42/2.44 give the section they end (last data section, `.init_array`) | wrong-output (low, `st_shndx`) | `crates/bald-layout-symbol-range/src/lib.rs` `section_of_value` via `script_symbol_shndx` | `a34_symval_05_gnu_end_symbols_name_the_section_they_end` | failing |
| A34-SYMVAL-06 | ld.lld mode: `_edata`/`edata` attributed to `.bss`, `__init_array_end` to `.dynamic`; LLD 23 uses the last non-NOBITS section and `.init_array` (`addOptionalRegular(end, os, -1)`) | wrong-output (low, `st_shndx`) | `crates/bald-layout-symbol-range/src/lib.rs` `section_of_value` via `script_symbol_shndx` | `a34_symval_06_lld_end_symbols_name_the_section_they_end` | fixed |
| A34-SYMVAL-07 | GNU mode: a referenced `_DYNAMIC`/`_GLOBAL_OFFSET_TABLE_` is `STT_NOTYPE` (and `_DYNAMIC` `GLOBAL HIDDEN` under `-pie`); GNU 2.42/2.44 always write `OBJECT LOCAL DEFAULT` (an unreferenced one already is) | wrong-output (low, metadata) | `crates/bald-layout-assign-values/src/lib.rs` `resolve_general` (`LinkerDefined` takes `STT_NOTYPE`) | `a34_symval_07_gnu_referenced_dynamic_and_got_are_objects` | fixed |
| A34-SYMVAL-08 | ld.lld mode: `_DYNAMIC`/`_GLOBAL_OFFSET_TABLE_` are `NOTYPE LOCAL DEFAULT` when referenced and `OBJECT LOCAL HIDDEN` when not; LLD 23 writes `NOTYPE LOCAL HIDDEN` either way | wrong-output (low, metadata) | `bald-layout-assign-values` `resolve_general`; `bald-layout-assign-records` `metadata_locals` | `a34_symval_08_lld_dynamic_and_got_are_notype_hidden` | fixed |
| A34-SYMVAL-09 | `--emit-relocs` `STT_SECTION` symbols carry the section name in `st_name` (both personalities); GNU 2.42/2.44 and LLD 18/23 write `st_name` 0 | wrong-output (low, `.strtab` bytes) | `crates/bald-layout-assign-relocs/src/lib.rs` `build` (`section_syms`) | `a34_symval_09_emit_relocs_section_symbols_are_unnamed` | fixed |
| A34-SYMVAL-10 | ld.lld mode `--emit-relocs`: a section symbol for every output section (`.hash`, `.dynsym`, `.dynstr`, `.rela.dyn`, `.dynamic`, `.got.plt`); LLD 23 `addSectionSymbols` names only sections holding a non-synthetic (or merge) input section | wrong-output (low, metadata) | `crates/bald-layout-assign-relocs/src/lib.rs` `build` (`named_sec`) | `a34_symval_10_lld_emit_relocs_has_no_synthetic_section_symbols` | fixed |
| A34-SYMVAL-11 | GNU mode `-shared --no-define-common`: the commons left undefined are `NOTYPE UND` in `.dynsym`/`.symtab`; GNU 2.42/2.44 keep `OBJECT UND` | wrong-output (low, metadata) | `crates/bald-elf-finish-resolution/src/post_resolution.rs` `apply` (type set on the definition; records use the reference's `undef_type`) | `a34_symval_11_gnu_no_define_common_imports_stay_objects` | verified baseline-pass; already repaired before 37a1fd8053 (excluded from recent100) |
| A34-SYMVAL-12 | GNU mode static non-PIE executable (no dynamic sections): a version script's `local: *` makes `.symtab` globals `LOCAL`; GNU 2.42/2.44 keep them `GLOBAL` (lead from FIXREGRESS3) | wrong-output (low, `.symtab` binding) | `crates/bald-layout-assign/src/lib.rs` (`localize_script_records` called whenever a version script is given; gate on `dyn_info.is_some()` for GNU) | `a34_symval_12_gnu_static_executable_ignores_version_script_locals` | fixed |

A34-SYMVAL-01 was already repaired before the qualified source point
`b788456d48`. Visibility conversion now uses `symtab_visibility` with the
actual linker personality before compaction; the remaining boolean in
`symtab_record_unless` controls version-name spelling only. The new regression
test passes against the immutable B788 optimized binary. All three output
modes (static, PIE and shared) also match pinned LLD 23 for hidden, internal
and hidden absolute symbols. This is verification of an existing repair,
not another finding counted toward the 66 baseline-failing repairs.
