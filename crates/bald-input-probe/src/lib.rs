//! Filesystem probes that retain negative lookups in the input cache.
#![forbid(unsafe_code)]

use bald_input_cache_state::{CacheRecorder, note_miss};
use std::path::Path;

pub fn exists(cache: CacheRecorder<'_>, path: &Path) -> bool {
    let found = path.exists();
    if !found {
        note_miss(cache, path);
    }
    found
}

pub fn is_file(cache: CacheRecorder<'_>, path: &Path) -> bool {
    let found = path.is_file();
    if !found {
        note_miss(cache, path);
    }
    found
}

/// Record both present candidates and failed probes during tool discovery.
/// Rejected tools are dependencies too: replacing one may make it compatible.
pub fn record_file_probe(
    context: &bald_input_load::InputContext<'_>,
    path: &Path,
) -> anyhow::Result<()> {
    // A full link may change only its compiler, leaving parsed-object records
    // unchanged. Refresh the ledger rather than retaining the old tool proof.
    bald_input_cache_state::mark_cache_stale(context.cache_recorder());
    if path.is_file() {
        bald_input_load::mmap_input(context, path)?;
    } else {
        bald_input_cache_state::note_miss(context.cache_recorder(), path);
    }
    Ok(())
}
