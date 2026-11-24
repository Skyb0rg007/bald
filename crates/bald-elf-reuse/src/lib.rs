//! The derived-result session an ELF structural relink shares with the
//! transforms it retains (CET, the Cortex-A53 erratum fix, image edits).
//!
//! Relocated section contents are not retained: applying the relocations
//! costs less than proving and replaying a retained result. A debug build of
//! mold (1.4 GB), cross-compiled and relinked after each of 13 edits, took
//! per cached full link with the proofs, against without: riscv64 1.5-2.4 s
//! against 1.0-1.2 s; aarch64 0.71-0.97 s against 0.33-0.38 s; ppc64le
//! 1.35-1.89 s against 0.37-0.42 s; s390x 0.58-0.96 s against 0.38-0.43 s;
//! x86-64 with basic-block sections and `--optimize-bb-jumps`, whose
//! instruction deletions were the last to keep the proofs, 3.9-4.3 s against
//! 3.3-3.6 s at a 74% hit rate.
use bald_input_types::FileRef;
use bald_relink_reuse::Session;
use std::sync::Arc;

pub struct Reuse {
    pub session: Arc<Session>,
}
impl Reuse {
    pub fn open(cache: bald_input_cache_state::CacheRead<'_>, files: &[FileRef<'_>]) -> Option<Self> {
        let session = Session::open_derived(cache, "elf")?;
        let _ = files;
        Some(Self { session })
    }
}
