use bald_input_cache_format::{CacheHeader, CacheOutputIdentity, OUTPUT_DIGEST_LEN, OutputDigest};
use bald_input_cache_io::{open_loaded_cache, read_exact_at};
use bald_input_cache_state::{CacheCommit, fast_relink_committed, record_published_seal, recorded_build_id};
use bald_input_name::metadata_identity;
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};

/// Record the seal in the link's own cache session, so that no other link
/// in this process can retain its output against it.
pub(super) fn published(cache: CacheCommit<'_>) {
    record_published_seal(cache, capture(cache));
}

fn capture(cache: CacheCommit<'_>) -> Option<(PathBuf, CacheOutputIdentity)> {
    cache.cache_path()?;
    let at = if fast_relink_committed(cache.read()) {
        let loaded = cache.read().loaded()?;
        let file = open_loaded_cache(cache.cache_path()?, loaded.file)?;
        // SAFETY: the cache session owns the mapping; the header is read
        // after its successful commit and before the compiler is released.
        let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
        let header = CacheHeader::decode(&map)?;
        (header.generation == loaded.generation
            && header.build_id_kind == 1
            && header.build_id_len as usize == OUTPUT_DIGEST_LEN)
            .then_some(header.build_id_offset)?
    } else {
        let id = recorded_build_id(cache.read())?;
        (id.wire_kind() == 1 && id.descriptor_len() as usize == OUTPUT_DIGEST_LEN).then_some(id.descriptor_offset())?
    };
    let output = cache.output_path()?;
    Some((output.to_owned(), capture_at(output, at)?))
}

fn capture_at(output: &Path, at: u64) -> Option<CacheOutputIdentity> {
    let file = File::open(output).ok()?;
    let before = file.metadata().ok()?;
    let identity = CacheOutputIdentity::of(&before, metadata_identity(&before));
    let mut bytes = [0; OUTPUT_DIGEST_LEN];
    read_exact_at(&file, &mut bytes, at).ok()?;
    let after = file.metadata().ok()?;
    (before.is_file() && identity == CacheOutputIdentity::of(&after, metadata_identity(&after)))
        .then(|| identity.with_digest(Some(OutputDigest::new(Some(at), bytes))))
}

/// Metadata proves an unchanged source cheaply. If Cargo has uplifted it,
/// the independent destination must instead match the pre-release content.
pub(super) fn verifies(
    before: &Metadata,
    after: &Metadata,
    destination: &File,
    expected: Option<CacheOutputIdentity>,
    links: bool,
) -> bool {
    let identity = |md: &Metadata| CacheOutputIdentity::of(md, metadata_identity(md));
    // A new hard link moves only the ctime.
    let same =
        if links { metadata_identity(before) == metadata_identity(after) } else { identity(before) == identity(after) };
    if same && expected.is_none_or(|seal| identity(before).with_digest(seal.digest()) == seal) {
        return true;
    }
    expected.is_some_and(|seal| {
        metadata_identity(before) == seal.identity()
            && seal.digest().is_some_and(|digest| {
                bald_input_cache_io::output_digest::matches_file(destination, before.len(), digest)
            })
    })
}

#[cfg(test)]
mod tests;
