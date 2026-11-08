# Audit 34 (round 2) — VERSIONS (symbol versioning and export control)

Differential runs against GNU ld 2.42 and LLD 23 (`llvm-readelf --dyn-syms -V -r`
comparisons, both personalities), including two random generators over
(object definitions × `.symver` spellings × version scripts × flags) and
(versioned shared library × versioned/weak references and overriding
definitions × output kind). Round-1 findings (ELFDYN, LTO, SCRIPT) are not
re-filed.

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-VERSIONS-01 | GNU mode folds plain `foo` into its own `.symver foo,foo@@V3` alias; GNU ld keeps plain `foo` as a second definition (exports `foo@@V1` too when the script gives it `V1`, and refuses with "multiple definition" when the script gives it `V3` or nothing) | wrong-output (missing export) / accepts-invalid | `bald-resolve-symver/src/lib.rs` `fold_versions` (default-version loop, `same_symbol` fold) | `crates/bald/tests/audit34_versions.rs::gnu_plain_name_beside_its_own_default_version_alias_keeps_its_script_version` | failing |
| A34-VERSIONS-02 | GNU mode non-PIE executable: a weak undefined `qux@V3` that no library provides is imported as unversioned `qux` (binds any `qux`); GNU ld refuses ("no symbol version section"), as bald does for `-pie`/`-shared` | wrong-output (version requirement dropped) | `bald-layout-dyn-inputs/src/weak.rs`, `bald-layout-dyn-imports/src/lib.rs` (`WeakUndef` import arm) | `crates/bald/tests/audit34_versions.rs::gnu_non_pie_weak_versioned_reference_without_the_version_is_refused` | failing |
| A34-VERSIONS-03 | GNU mode: an executable's versioned definition overriding a library's is matched LLD's way: exe `baz@V3` vs library `baz@@V3` is exported (GNU: not), exe `qux@@V3` vs library `qux@V3` is not exported (GNU: exported) | wrong-output (export set / interposition) | GNU-mode DSO-override export rule (dynamic export scan / resolution's DSO-defined flag) | `crates/bald/tests/audit34_versions.rs::gnu_executable_version_overrides_match_library_versions_the_gnu_way` | failing |
