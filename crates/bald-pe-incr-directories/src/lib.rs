//! The image data directories a re-placing PE patch keeps true beyond the
//! exception table: base relocations, imports it adds, and /GUARD:CF's
//! tables in the load configuration.
pub mod guard;
pub mod imports;
pub mod relocs;
