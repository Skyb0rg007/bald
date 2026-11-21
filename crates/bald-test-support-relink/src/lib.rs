//! Differential relink fuzzing: a driver that links a generated program
//! (`bald-test-support-relink-program`) through the relink cache and from
//! scratch after every seeded edit, and checks the two against each other.
//! The per-format tests (`elf_relink_fuzz`, `pe_relink_fuzz`,
//! `macho_relink_fuzz`, `wasm_relink_fuzz`) implement [`session::Format`];
//! `scripts/README.md` describes the long mode.

pub mod coarse_mount;
pub mod exec;
pub mod session;
pub(crate) mod timing;
