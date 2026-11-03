//! The image data directories a re-placing PE patch keeps true: the
//! exception table, base relocations, imports it adds, and /GUARD:CF's
//! tables in the load configuration, and the CodeView GUID.
pub mod guid;
pub mod imports;
pub mod pdata;
pub mod relocs;
pub mod retire;

mod import_order;
mod new_relocs;
