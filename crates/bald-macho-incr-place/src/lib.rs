//! The state an `--incremental` link records, which objects a relink
//! changed, and where their atoms go (docs/macho-incremental.md).

pub mod changed;
pub mod place;
pub mod record;
