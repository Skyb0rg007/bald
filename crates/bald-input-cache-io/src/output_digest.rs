//! The output's digest, which proves it unchanged where its timestamps
//! cannot: on a filesystem with coarse times (FAT's two seconds, whole
//! seconds on HFS+, 128-byte ext4 inodes and many FUSE mounts), a rewrite
//! at the same size within their tick keeps every time the cache recorded.
//! Bald's own touch leaves each recorded output inside that tick, so there
//! every record carries a digest and every proof checks it. Elsewhere both
//! cost one branch.

use bald_input_cache_format::{CacheOutputIdentity, OUTPUT_DIGEST_LEN, OutputDigest};
use std::path::Path;

const _: () = assert!(OUTPUT_DIGEST_LEN == bald_output_digest::DIGEST_LEN);

/// `identity`, the output at `path` as just settled, with a digest of its
/// bytes if its times are coarse. `build_id_at` is where this link wrote a
/// content-hash build ID of the digest's length: that ID is the digest of
/// the rest of the output, so recording it reads twenty bytes, not the
/// output.
pub fn seal(
    identity: CacheOutputIdentity,
    path: &Path,
    build_id_at: Option<u64>,
) -> CacheOutputIdentity {
    if !identity.coarse() {
        return identity;
    }
    identity.with_digest(digest(path, identity, build_id_at))
}

fn digest(
    path: &Path,
    identity: CacheOutputIdentity,
    build_id_at: Option<u64>,
) -> Option<OutputDigest> {
    let file = std::fs::File::open(path).ok()?;
    digest_sized(&file, identity.identity().size, build_id_at, false)
}

/// `read`: read the output rather than map it (see `digest_of`).
fn digest_sized(
    file: &std::fs::File,
    size: u64,
    build_id_at: Option<u64>,
    read: bool,
) -> Option<OutputDigest> {
    let Some(at) = build_id_at else {
        let bytes = digest_of(file, size, 0..0, read)?;
        return Some(OutputDigest::new(None, bytes));
    };
    let mut bytes = [0; OUTPUT_DIGEST_LEN];
    (at.checked_add(OUTPUT_DIGEST_LEN as u64)? <= size).then_some(())?;
    crate::read_exact_at(file, &mut bytes, at).ok()?;
    Some(OutputDigest::new(Some(at), bytes))
}

/// The digest of `file`, an output about to be released to a build that may
/// rewrite it before its identity settles (where mtime moves at writeback):
/// `confirm` later proves the settled output still holds these bytes.
/// `build_id_at` is as for `seal`; with it this reads twenty bytes, and
/// otherwise hashes the output, through the descriptor the caller holds.
pub fn take(file: &std::fs::File, build_id_at: Option<u64>) -> Option<OutputDigest> {
    digest_sized(file, file.metadata().ok()?.len(), build_id_at, true)
}

/// `identity`, the output at `path` as settled after its release, if it
/// still holds the bytes `released` (see `take`) describes, with that digest
/// where its times are coarse; otherwise, or without one, `disowned`, so the
/// next link is full rather than keeping an output the build rewrote.
pub fn confirm(
    identity: CacheOutputIdentity,
    path: &Path,
    released: Option<OutputDigest>,
) -> CacheOutputIdentity {
    match released {
        Some(digest) if holds(path, identity.identity().size, digest, true) => {
            identity.with_digest(identity.coarse().then_some(digest))
        }
        _ => identity.disowned(),
    }
}

/// Whether the output at `path` still holds the bytes `recorded` describes:
/// always, as far as this check goes, where its times are fine-grained; on
/// coarse ones only if its digest matches. A coarse record without one (an
/// older cache, a failed read) proves nothing.
pub fn matches(recorded: CacheOutputIdentity, path: &Path) -> bool {
    if !recorded.coarse() {
        return true;
    }
    recorded
        .digest()
        .is_some_and(|digest| holds(path, recorded.identity().size, digest, false))
}

/// Whether the file at `path` is `size` bytes whose digest is `digest`.
fn holds(path: &Path, size: u64, digest: OutputDigest, read: bool) -> bool {
    let zeroed = match digest.build_id_at().map(usize::try_from) {
        None => 0..0,
        Some(Ok(at)) => at..at.saturating_add(OUTPUT_DIGEST_LEN),
        Some(Err(_)) => return false,
    };
    std::fs::File::open(path)
        .ok()
        .and_then(|file| digest_of(&file, size, zeroed, read))
        .is_some_and(|bytes| bytes == digest.bytes())
}

/// The digest of `file`, which must be `size` bytes, with `zeroed` read as
/// zeros. Hashed in parallel, in the build ID's chunks, through a mapping
/// or, with `read`, by reading it: where mtime moves at writeback, FUSE
/// drops a file's page cache at every open, and faulting a mapping in page
/// by page from the server took three times as long as reading it.
fn digest_of(
    file: &std::fs::File,
    size: u64,
    zeroed: std::ops::Range<usize>,
    read: bool,
) -> Option<[u8; OUTPUT_DIGEST_LEN]> {
    if file.metadata().ok()?.len() != size || zeroed.end as u64 > size {
        return None;
    }
    if read {
        let len = usize::try_from(size).ok()?;
        return bald_output_digest::digest_reading(len, zeroed, |buffer, at| {
            crate::read_exact_at(file, buffer, at).is_ok()
        });
    }
    if size == 0 {
        return Some(bald_output_digest::digest_zeroing(&[], zeroed));
    }
    // SAFETY: a read-only view of the output, dropped before this returns.
    // A concurrent truncation is the hazard every reader of a mapped output
    // accepts.
    let map = unsafe { memmap2::Mmap::map(file) }.ok()?;
    (map.len() as u64 == size).then(|| bald_output_digest::digest_zeroing(&map, zeroed))
}
