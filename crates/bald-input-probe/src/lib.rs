//! Filesystem probes that retain negative lookups in the input cache.
#![forbid(unsafe_code)]
use bald_input_cache_state::CacheRecorder;
use std::path::Path;
pub fn exists(cache: CacheRecorder<'_>, path: &Path) -> bool {
    let found = path.exists();
    if !found {
        bald_input_cache_state::note_miss(cache, path);
    }
    found
}
pub fn is_file(cache: CacheRecorder<'_>, path: &Path) -> bool {
    let found = path.is_file();
    if !found {
        bald_input_cache_state::note_miss(cache, path);
    }
    found
}
