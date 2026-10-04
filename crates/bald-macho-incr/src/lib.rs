//! Mach-O incremental relinking: the state an `--incremental` link
//! records, and the patch that re-places only changed objects
//! (docs/macho-incremental.md).

pub mod record;
