No first-party Rust crate may exceed 1,000 lines across its src/**/*.rs files.

First-party crates must forbid `clippy::pub_use`: import items from their defining modules instead of re-exporting them with `pub use`. Workspace members must inherit `[workspace.lints]` with `workspace = true` in their `[lints]` table.
