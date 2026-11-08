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
| A34-VERSIONS-04 | ld.lld mode: an executable's `dat@@V1` (script declares `V1`) does not absorb a shared library's `dat@V1` (LLD `redirectSymbols` → `exportDynamic`), so it is not exported | wrong-output (missing export, low) | ld.lld-mode version redirection (`bald-resolve-symver` combines object spellings only; DSO side never matched) — related to A34-LTO-10 | `crates/bald/tests/audit34_versions.rs::lld_executable_default_version_absorbs_a_library_nondefault_spelling` | failing |
| A34-VERSIONS-05 | GNU mode `-E` executable: an explicitly versioned override `dat@V1` of a library's `dat@V1` is hidden by `V1`'s `local: *`; GNU keeps it (no hiding under `--export-dynamic`) | wrong-output (missing export) | `bald-layout-dyn-scan/src/lib.rs` (`!lld_exports && symver.is_some() && !shared` → `classify_full`) | `crates/bald/tests/audit34_versions.rs::gnu_export_dynamic_keeps_a_versioned_override_matched_by_its_node_locals` | failing |
