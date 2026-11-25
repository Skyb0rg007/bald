No first-party Rust crate may exceed 1,000 lines across its src/**/*.rs files.

Commit as `kevinheavey` (author and committer): set it in the repository config and verify both before committing.

Keep raw logs, profiles, archives, compiled fixtures and large measurement dumps out of Git; commit only sources, generators, concise reports and manifests with archive locations/checksums. Do not split archives to get under size limits (`scripts/check-git-size.py`).

Keep GitHub Actions workflows `workflow_dispatch`-only. Do not dispatch or rerun CI unless asked.

Do not use `#[path]`, including through `cfg_attr` (`scripts/check-path-attributes.py`).

Workspace members inherit `[workspace.lints]` (`[lints] workspace = true`), which forbids `pub use` re-exports and wildcard imports. Wildcards are only allowed for `prelude::*` and `use super::*` in tests (`scripts/check-wildcard-imports.py`).
