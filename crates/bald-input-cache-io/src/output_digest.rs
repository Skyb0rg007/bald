//! The output's digest, which proves it unchanged where its timestamps
//! cannot: on a filesystem with coarse times (FAT's two seconds, whole
//! seconds on HFS+, 128-byte ext4 inodes and many FUSE mounts), a rewrite
//! at the same size within their tick keeps every time the cache recorded.
//! Bald's own touch leaves each recorded output inside that tick, so there
//! every record carries a digest and every proof checks it. Elsewhere both
//! cost one branch.

use bald_input_cache_format::{CacheOutputIdentity, OUTPUT_DIGEST_LEN, OutputDigest};
use bald_output_digest::DigestPartial;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

const _: () = assert!(OUTPUT_DIGEST_LEN == bald_output_digest::DIGEST_LEN);

/// What one link learns of its output's digest, kept in its cache session.
#[derive(Default)]
pub struct OutputDigests {
    required: AtomicBool,
    retained: OnceLock<(u64, OutputDigest)>,
    /// The size and digest of the output as this link wrote or patched it,
    /// taken from its bytes in memory rather than read back.
    written: OnceLock<(u64, [u8; OUTPUT_DIGEST_LEN])>,
    /// The digest taken as the build was released (see `take`).
    released: OnceLock<Option<OutputDigest>>,
    /// The size and chunk partials of the output `matches` proved.
    verified: OnceLock<(u64, Vec<DigestPartial>)>,
    /// File ranges a full link left unwritten, ascending: they read as zeros.
    unwritten: OnceLock<Vec<(u64, u64)>>,
}

impl OutputDigests {
    /// Remember an already computed final content-hash ID; never request hashing.
    pub fn record_retained(&self, size: u64, at: u64, digest: [u8; OUTPUT_DIGEST_LEN]) {
        let _ = self.retained.set((size, OutputDigest::new(Some(at), digest)));
    }
    pub fn retained(&self, size: u64) -> Option<OutputDigest> {
        let &(written, digest) = self.retained.get()?;
        (size == written).then_some(digest)
    }

    /// Note the ranges of the output a full link wrote nothing to (an
    /// `--incremental` link's room): a copy of the output need not hold them.
    pub fn record_unwritten(&self, ranges: Vec<(u64, u64)>) {
        let _ = self.unwritten.set(ranges);
    }
    pub fn unwritten(&self) -> &[(u64, u64)] {
        self.unwritten.get().map_or(&[], Vec::as_slice)
    }

    /// Request an explicit output-content seal even on fine timestamp hosts.
    pub fn require(&self) {
        self.required.store(true, Ordering::Relaxed);
    }
    pub fn required(&self) -> bool {
        self.required.load(Ordering::Relaxed)
    }

    /// Note the digest of the `size`-byte output this link just wrote.
    pub fn record_written(&self, size: u64, digest: [u8; OUTPUT_DIGEST_LEN]) {
        let _ = self.written.set((size, digest));
    }

    /// Note the digest of an output written from `parts` (in order, the
    /// whole file) for `path`, where the cache will need it (see
    /// `needed_at`). Hashes memory just written, not the file.
    pub fn note_written(&self, path: &Path, parts: &[&[u8]]) {
        if self.required() || needed_at(path) {
            let size = parts.iter().map(|part| part.len() as u64).sum();
            self.record_written(size, bald_output_digest::digest_parts(parts));
        }
    }

    /// After a patch rewrote the byte ranges `dirty` of the output at
    /// `path`, which `matches` proved just before, note its digest: the
    /// proof's chunks, with only those the patch touched read again.
    /// Nothing without such a proof (fine times need no digest).
    pub fn note_patched(&self, path: &Path, dirty: &[std::ops::Range<usize>]) {
        let Some((size, partials)) = self.verified.get() else {
            return;
        };
        let digest = std::fs::File::open(path).ok().and_then(|file| {
            let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
            let old = usize::try_from(*size).ok()?;
            let digest = bald_output_digest::digest_updating(&mut partials.clone(), old, len, dirty, |buffer, at| {
                crate::read_exact_at(&file, buffer, at).is_ok()
            })?;
            Some((len as u64, digest))
        });
        if let Some((size, digest)) = digest {
            self.record_written(size, digest);
        }
    }

    /// Note the digest taken as the build was released (see `take`).
    pub fn release(&self, digest: Option<OutputDigest>) {
        let _ = self.released.set(digest);
    }

    /// The digest `release` noted, if the build was released before the
    /// output's identity settled: teardown records it only if it holds.
    pub fn released(&self) -> Option<Option<OutputDigest>> {
        self.released.get().copied()
    }

    /// The digest noted for a `size`-byte output, if any.
    fn written(&self, size: u64) -> Option<OutputDigest> {
        let &(written, bytes) = self.written.get()?;
        (written == size).then(|| OutputDigest::new(None, bytes))
    }
}

/// Whether this process forked to release the build before its teardown
/// (see `note_forked`): only then does `take` need a digest where the
/// output's mtime moves at writeback.
static FORKED: AtomicBool = AtomicBool::new(false);

/// Whether this process is the teardown child of a forked link.
pub fn forked() -> bool {
    FORKED.load(Ordering::Relaxed)
}
/// Note that this process is the teardown child of a forked link.
pub fn note_forked() {
    FORKED.store(true, Ordering::Relaxed);
}

/// Whether the cache will need a digest of `file`, the output being
/// written: where its mtime moves at writeback, for a forked link's release
/// (see `take`), or its times are coarse (see `seal`). At most one
/// `fstatfs` and one `fstat`.
pub fn needed(file: &std::fs::File) -> bool {
    (FORKED.load(Ordering::Relaxed) && crate::mtime_moves_at_writeback(file))
        || file.metadata().is_ok_and(|md| coarse(&md))
}

/// `needed` for an output to be published at `path`, told by the directory
/// that will hold it (the file may still be at its working name), without
/// opening anything.
pub(crate) fn needed_at(path: &Path) -> bool {
    let dir = (path.parent()).filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    (FORKED.load(Ordering::Relaxed) && crate::mtime_moves_at_writeback_at(dir))
        || std::fs::metadata(dir).is_ok_and(|md| coarse(&md))
}

fn coarse(md: &std::fs::Metadata) -> bool {
    CacheOutputIdentity::of(md, crate::stat_id(md)).coarse()
}

/// `identity`, the output at `path` as just settled, with a digest of its
/// bytes if its times are coarse. `build_id_at` is where this link wrote a
/// content-hash build ID of the digest's length: that ID is the digest of
/// the rest of the output, so recording it reads twenty bytes, not the
/// output. Without one, a digest `digests` noted from the bytes this link
/// wrote serves, and otherwise the output is hashed.
pub fn seal(
    identity: CacheOutputIdentity,
    path: &Path,
    build_id_at: Option<u64>,
    digests: Option<&OutputDigests>,
) -> CacheOutputIdentity {
    if !identity.coarse() && !digests.is_some_and(OutputDigests::required) {
        return identity;
    }
    let size = identity.identity().size;
    let written = digests.filter(|d| build_id_at.is_none() || d.required());
    if let Some(digest) = written.and_then(|digests| digests.written(size)) {
        return identity.with_digest(Some(digest));
    }
    identity.with_digest(digest(path, identity, build_id_at))
}

fn digest(path: &Path, identity: CacheOutputIdentity, build_id_at: Option<u64>) -> Option<OutputDigest> {
    let file = std::fs::File::open(path).ok()?;
    digest_sized(&file, identity.identity().size, build_id_at)
}

fn digest_sized(file: &std::fs::File, size: u64, build_id_at: Option<u64>) -> Option<OutputDigest> {
    let Some(at) = build_id_at else {
        let partials = partials_of(file, size, 0..0, None)?;
        let bytes = bald_output_digest::digest_finish(&partials, usize::try_from(size).ok()?);
        return Some(OutputDigest::new(None, bytes));
    };
    let mut bytes = [0; OUTPUT_DIGEST_LEN];
    (at.checked_add(OUTPUT_DIGEST_LEN as u64)? <= size).then_some(())?;
    crate::read_exact_at(file, &mut bytes, at).ok()?;
    Some(OutputDigest::new(Some(at), bytes))
}

/// The digest of the output at `path`, about to be released to a build that
/// may rewrite it before its identity settles (where mtime moves at
/// writeback): `confirm` later proves the settled output still holds these
/// bytes. `build_id_at` and `digests` are as for `seal`. A digest noted from
/// the bytes written costs nothing: no open and not even a `stat`, either
/// of which can make a FUSE mount write back and drop the file's pages, and
/// `confirm` checks the size with the bytes. A build ID reads twenty bytes,
/// and otherwise the output is hashed by reading it.
pub fn take(path: &Path, build_id_at: Option<u64>, digests: Option<&OutputDigests>) -> Option<OutputDigest> {
    let written = digests.filter(|d| build_id_at.is_none() || d.required());
    if let Some(&(_, bytes)) = written.and_then(|digests| digests.written.get()) {
        return Some(OutputDigest::new(None, bytes));
    }
    let file = std::fs::File::open(path).ok()?;
    digest_sized(&file, file.metadata().ok()?.len(), build_id_at)
}

/// `identity`, the output at `path` as settled after its release, if it
/// still holds the bytes `released` (see `take`) describes, with that digest
/// where its times are coarse; otherwise, or without one, `disowned`, so the
/// next link is full rather than keeping an output the build rewrote.
pub fn confirm(identity: CacheOutputIdentity, path: &Path, released: Option<OutputDigest>) -> CacheOutputIdentity {
    match released {
        Some(digest) if holds(path, identity.identity().size, digest, None) => {
            identity.with_digest(identity.coarse().then_some(digest))
        }
        _ => identity.disowned(),
    }
}

/// Whether the output at `path` still holds the bytes `recorded` describes:
/// always, as far as this check goes, where its times are fine-grained; on
/// coarse ones only if its digest matches. A coarse record without one (an
/// unsealed record, a failed read) proves nothing. `digests` keeps the chunks
/// hashed, for a patch to update (see `OutputDigests::note_patched`).
pub fn matches(recorded: CacheOutputIdentity, path: &Path, digests: Option<&OutputDigests>) -> bool {
    if !recorded.coarse() {
        return true;
    }
    recorded.digest().is_some_and(|digest| holds(path, recorded.identity().size, digest, digests))
}

/// Whether the file at `path` is `size` bytes whose digest is `digest`;
/// `keep` notes the chunks of a digest taken over the whole file.
fn holds(path: &Path, size: u64, digest: OutputDigest, keep: Option<&OutputDigests>) -> bool {
    let zeroed = match digest.build_id_at().map(usize::try_from) {
        None => 0..0,
        Some(Ok(at)) => at..at.saturating_add(OUTPUT_DIGEST_LEN),
        Some(Err(_)) => return false,
    };
    let (Ok(file), Ok(len)) = (std::fs::File::open(path), usize::try_from(size)) else {
        return false;
    };
    let whole = zeroed.is_empty();
    let Some(partials) = partials_of(&file, size, zeroed, Some(digest.bytes())) else {
        return false;
    };
    if bald_output_digest::digest_finish(&partials, len) != digest.bytes() {
        return false;
    }
    if let Some(digests) = keep.filter(|_| whole) {
        let _ = digests.verified.set((size, partials));
    }
    true
}

/// Verify an independently owned copy against a content seal, regardless of
/// timestamp precision. Descriptor reads also handle truncation without SIGBUS.
pub fn matches_file(file: &std::fs::File, size: u64, digest: OutputDigest) -> bool {
    let Some(len) = usize::try_from(size).ok() else {
        return false;
    };
    let zeroed = match digest.build_id_at().map(usize::try_from) {
        None => 0..0,
        Some(Ok(at)) => at..at.saturating_add(OUTPUT_DIGEST_LEN),
        Some(Err(_)) => return false,
    };
    partials_of(file, size, zeroed, Some(digest.bytes()))
        .is_some_and(|parts| bald_output_digest::digest_finish(&parts, len) == digest.bytes())
}

/// Manifest-only records carry an explicit content seal; validate it even
/// when metadata appears precise. Derived-table caches keep their usual gate.
pub fn matches_cached(loaded: &bald_input_cache_format::Loaded<'_>, path: &Path, keep: Option<&OutputDigests>) -> bool {
    if let Some(digest) = loaded.out_digest.filter(|_| loaded.index.is_empty()) {
        holds(path, loaded.out_size, digest, keep)
    } else {
        matches(loaded.output(), path, keep)
    }
}

/// The digest chunks of `file`, which must be `size` bytes, with `zeroed`
/// read as zeros: hashed in parallel, in the build ID's chunks, read through
/// the descriptor. Reading was never slower than faulting in a mapping: on
/// ext4, from the page cache, 1.8 against 2.1 ms for 31 MB and 7.7 against
/// 9.5 ms for 226 MB (median); on a FUSE mount, which drops a file's page
/// cache at every open and serves a mapping page by page, 26 against 36 ms
/// and 84-114 against 163-177 ms.
fn partials_of(
    file: &std::fs::File,
    size: u64,
    zeroed: std::ops::Range<usize>,
    expected_id: Option<[u8; OUTPUT_DIGEST_LEN]>,
) -> Option<Vec<DigestPartial>> {
    if file.metadata().ok()?.len() != size || zeroed.end as u64 > size {
        return None;
    }
    let len = usize::try_from(size).ok()?;
    bald_output_digest::partials_reading(len, zeroed.clone(), |buffer, at| {
        if crate::read_exact_at(file, buffer, at).is_err() {
            return false;
        }
        // The digest excludes its own descriptor. Check that descriptor too,
        // using the bytes already read, before the hasher zeros them. Handle
        // IDs straddling digest chunks without another file read.
        let start = zeroed.start.max(at as usize);
        let end = zeroed.end.min(at as usize + buffer.len());
        start >= end
            || expected_id.is_none_or(|id| {
                buffer[start - at as usize..end - at as usize] == id[start - zeroed.start..end - zeroed.start]
            })
    })
}
