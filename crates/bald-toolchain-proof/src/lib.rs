//! What a link that ran an LTO compiler depends on outside its inputs and
//! command line, recorded so that an unchanged relink may reuse its output:
//! toolchain files by their size and times, the directories they were
//! found in by their listings, and a marker that the cache is null-only
//! (any changed input links in full; the compiler's output is never
//! patched). None of these are inputs, so a null relink's
//! `--dependency-file` leaves them out as the full link did.
use bald_input_cache_state::{note_miss, veto_null};
use bald_input_load::InputContext;
use std::path::{Path, PathBuf};

/// A toolchain file, proved by its size and times alone: the recorded
/// digest matches no content, so any change to its times means a full link,
/// and neither this link nor its cache write reads the file. A missing one
/// is recorded as missing. Whether it is a regular file.
pub fn tool(context: &InputContext<'_>, path: &Path) -> bool {
    let cache = context.cache_recorder();
    let metadata = std::fs::metadata(context.resolve(path)).ok().filter(std::fs::Metadata::is_file);
    match (metadata, path.to_str()) {
        (Some(metadata), Some(name)) => {
            bald_input_cache_state::note_input_with_size(
                cache,
                name,
                bald_input_note::Bytes::Unproven(&[]),
                metadata.len(),
                bald_input_name::note_time(&metadata),
                bald_input_name::changed_recently(&metadata),
                Some(bald_input_fingerprint::UNKNOWN_CONTENT_HASH),
            );
            exclude(context, name);
            true
        }
        // Not a file, or a name the ledger cannot hold.
        (Some(_), None) => {
            veto_null(cache);
            false
        }
        (None, _) => {
            note_miss(cache, path);
            false
        }
    }
}

/// A directory's exact entries, proved by enumerating it again; a missing
/// one is recorded as missing. `None` when it cannot be proved.
pub fn listing(context: &InputContext<'_>, dir: &Path) -> Option<()> {
    let cache = context.cache_recorder();
    let Ok(listing) = bald_input_cache_notes::directory::read(&context.resolve(dir)) else {
        note_miss(cache, dir);
        return Some(());
    };
    // Zero: the directory changed while it was read.
    (listing.hash != 0).then_some(())?;
    bald_input_cache_state::note_input_with_size(
        cache,
        dir.to_str()?,
        bald_input_note::Bytes::Unproven(&[]),
        bald_input_cache_notes::directory::SIZE,
        listing.time,
        false,
        Some(listing.hash),
    );
    exclude(context, dir.to_str()?);
    Some(())
}

/// `PATH` and the listing of each of its directories, for a toolchain
/// found on it: a program placed earlier on `PATH` changes the listing.
pub fn path_listings(context: &InputContext<'_>) -> Option<Vec<PathBuf>> {
    environment(context, &["PATH"]);
    let dirs: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    for dir in &dirs {
        listing(context, dir)?;
    }
    Some(dirs)
}

/// The values of environment variables, which a relink must find unchanged.
pub fn environment(context: &InputContext<'_>, names: &[&str]) {
    note_miss(context.cache_recorder(), Path::new(&bald_input_cache_notes::environment::snapshot(names)));
}

/// Mark the cache null-only. Call last, once every dependency is recorded.
pub fn null_only(context: &InputContext<'_>) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let marker = std::ffi::OsStr::from_bytes(bald_input_cache_notes::null_only::RAW);
        note_miss(context.cache_recorder(), Path::new(marker));
    }
    #[cfg(not(unix))]
    veto_null(context.cache_recorder());
}

/// Leave a checked toolchain path out of a null relink's dependency file.
fn exclude(context: &InputContext<'_>, name: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = [bald_input_cache_notes::null_only::TOOL_RAW, name.as_bytes()].concat();
        note_miss(context.cache_recorder(), Path::new(std::ffi::OsStr::from_bytes(&raw)));
    }
    #[cfg(not(unix))]
    let _ = (context, name);
}
