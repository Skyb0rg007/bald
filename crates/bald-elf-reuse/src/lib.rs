//! The derived-result session an ELF structural relink shares with the
//! transforms it retains (CET, the Cortex-A53 erratum fix, image edits).
//!
//! Relocated section contents are not retained: applying the relocations
//! costs less than proving and replaying a retained result, on every target
//! measured (including x86-64 with `--optimize-bb-jumps`).
use bald_input_types::FileRef;
use bald_relink_reuse::Session;
use std::sync::Arc;

pub struct Reuse {
    pub session: Arc<Session>,
}
impl Reuse {
    pub fn open(cache: bald_input_cache_state::CacheRead<'_>, files: &[FileRef<'_>]) -> Option<Self> {
        let session = Session::open_derived(cache, bald_relink_reuse::ReuseStore::Elf)?;
        let _ = files;
        Some(Self { session })
    }
}
