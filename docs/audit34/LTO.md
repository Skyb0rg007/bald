# Audit 34 — LTO and ELF static symbol resolution

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-LTO-01 | GNU: a GCC IR archive member whose only definition of a current COMMON is weak is loaded for real (its strong definitions override weak ones / clash), where GNU ld only lets the plugin see it | wrong-output / rejection | crates/bald-resolve-lazy-table/src/lib.rs (PLUGIN_IR_DEFINITION upgrade), crates/bald-resolve-extract-seeds/src/lib.rs `upgrade_common` | crates/bald/tests/audit34_lto.rs::gnu_gcc_ir_member_with_weak_definition_of_a_common_is_not_loaded | failing |
| A34-LTO-02 | ld.lld: `--undefined-glob` matching a shared-library symbol makes the library needed but does not import the symbol into `.dynsym` | wrong-output (low) | crates/bald-dso-selection-policy `force_glob_providers`, crates/bald-layout-dyn-select/src/selection.rs | crates/bald/tests/audit34_lto.rs::lld_undefined_glob_imports_a_matching_shared_library_symbol | failing |
