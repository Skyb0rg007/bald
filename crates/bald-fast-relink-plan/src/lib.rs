//! Owned transaction plans produced by a fast-relink proof.

use bald_input_cache_patch::PatchPlan;

pub enum FastVerdict {
    /// Nothing usable: run the full link.
    Full,
    /// The existing output is correct once these cache bookkeeping writes
    /// and the observable output-mtime bump are committed.
    Null(CacheUpdatePlan),
    /// Shape-preserving input drift can be applied to the existing output.
    Patch(FastPatchPlan),
}

pub struct FastPatchPlan {
    /// Output-file mutations, intentionally free of cache bookkeeping.
    pub output: PatchPlan,
    /// Cache changes to commit only after the output patch succeeds.
    pub cache: CacheUpdatePlan,
}

#[derive(Default)]
pub struct CacheUpdatePlan {
    pub repairs: Vec<CacheMtimeRepair>,
    pub rename: Option<CacheRenamePlan>,
}

/// A content-proven input whose cached timestamp can be refreshed.
pub struct CacheMtimeRepair {
    pub path: String,
    pub note_mtime_off: usize,
    pub entry_mtime_off: Option<usize>,
    /// Present when a stable file-handle read already proved the timestamp.
    /// Small serial probes deliberately defer the final stat to commit time.
    pub verified_mtime_ns: Option<u64>,
}

/// Same-length cache-file path replacements for a positional rename hit.
/// The relaxed header is invalidated first and restored last, so a torn
/// update can only force a later full link.
pub struct CacheRenamePlan {
    pub writes: Vec<(usize, String)>,
    pub args_hash: u64,
    pub rename_args_hash: u64,
}
