No first-party Rust crate may exceed 1,000 lines across its src/**/*.rs files.

For assistant-created commits, explicitly use `kevinheavey` as both Git author and committer. Configure the repository identity rather than relying on environment defaults, and verify both identities before committing.

Keep bulk audit and benchmark output outside Git: raw logs, profiles, archives, compiled fixtures, and large measurement dumps belong in artifact storage. Commit regression sources, generators, concise reports, and small manifests with archive locations/checksums. Do not split archives into smaller files to bypass size limits. `scripts/check-git-size.py` enforces this for audit output directories.

For now, keep GitHub Actions workflows manual-only (`workflow_dispatch`). Do not dispatch or rerun CI unless the user explicitly requests it.

Do not use `#[path]`, including through `cfg_attr`. Use conventional Rust module layouts and Cargo dependencies for shared code. `scripts/check-path-attributes.py` enforces this for first-party Rust sources, including tests, benchmarks and fuzz targets.

First-party crates must forbid `clippy::pub_use`: import items from their defining modules instead of re-exporting them with `pub use`. Workspace members must inherit `[workspace.lints]` with `workspace = true` in their `[lints]` table.

Do not use wildcard imports (`use path::*`, including enum variants): name each item. The only exceptions are `prelude::*` and `use super::*` in test code. Clippy forbids `wildcard_imports` and `enum_glob_use`; `scripts/check-wildcard-imports.py` covers what clippy skips (integration tests, function-local imports, `use super::*`).
