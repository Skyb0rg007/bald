# Audit 34 — ELFDYN (ELF dynamic output and symbol resolution)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-ELFDYN-01 | ld.lld mode folds plain `foo` into its `.symver foo,foo@V1` twin by GNU's same-body rule instead of LLD's same-version rule: drops `foo@@V2` when the script gives `foo` another version, and keeps an extra `foo@@V1` when it gives it `V1` | wrong-output (export set) | `bald-resolve-symver/src/lib.rs` `fold_versions` (`compat` loop) | `crates/bald/tests/audit34_elfdyn.rs::lld_keeps_plain_symver_twin_assigned_to_another_version`, `::lld_merges_plain_foo_given_the_symver_version_into_it` | failing |
| A34-ELFDYN-02 | ld.lld mode reports "duplicate symbol" for plain `foo` beside a different body spelled `foo@@V2`; LLD 23 links and exports `foo@@V2` at plain `foo` | rejection | `bald-resolve-symver/src/lib.rs` `fold_versions` (default-version loop, `merge_definition`) | `crates/bald/tests/audit34_elfdyn.rs::lld_accepts_plain_foo_beside_a_different_default_version_body` | failing |
