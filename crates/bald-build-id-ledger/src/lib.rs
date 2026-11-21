//! The chunk digests behind an output's content-hash build ID, kept beside
//! its relink cache. A patch then digests the chunks it wrote instead of the
//! whole image: hashing a 3 GB debug image again was most of what a small
//! patch of it cost.
//!
//! The record proves nothing by itself. It is used only when its digests
//! finish to the build ID the image carried before the patch, which the
//! relink proof has already tied to the cached link.
use bald_output_digest::{
    DIGEST_CHUNK, DIGEST_LEN, DigestPartial, digest_chunk_partial, digest_finish, digest_partials, digest_zero_chunk,
};
use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};
use std::ops::Range;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BALDBID1";
/// The bytes of a piece [`same`] speaks of.
pub const PIECE: u64 = DIGEST_CHUNK as u64;
const PARTIAL: usize = std::mem::size_of::<DigestPartial>();

fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".build-id")
}

/// Record the chunk digests of a `len`-byte output, taken with its build-ID
/// descriptor zeroed. Failing to leaves no record.
pub fn save(cache: &Path, len: usize, partials: &[DigestPartial]) {
    let mut bytes = Vec::with_capacity(16 + partials.len() * PARTIAL);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&(len as u64).to_le_bytes());
    bytes.extend(partials.iter().flatten().flatten());
    let path = path(cache);
    if std::fs::write(&path, bytes).is_err() {
        let _ = std::fs::remove_file(path);
    }
}

fn load(cache: &Path) -> Option<(usize, Vec<DigestPartial>)> {
    let bytes = std::fs::read(path(cache)).ok()?;
    let (header, body) = bytes.split_at_checked(16)?;
    (header[..8] == *MAGIC).then_some(())?;
    let len = usize::try_from(u64::from_le_bytes(header[8..].try_into().ok()?)).ok()?;
    let partials: Vec<DigestPartial> = body
        .as_chunks::<PARTIAL>()
        .0
        .iter()
        .map(|partial| {
            let mut lanes = DigestPartial::default();
            for (lane, bytes) in lanes.iter_mut().zip(partial.as_chunks::<16>().0) {
                *lane = *bytes;
            }
            lanes
        })
        .collect();
    (body.len() == partials.len() * PARTIAL).then_some((len, partials))
}

/// The build ID of `image`, a patched output whose descriptor is zeroed.
/// Before the patch it was `old_len` bytes carrying `old_id`. The patch
/// rewrote the bytes in `dirty` at most, and where it lengthened the file
/// the bytes it did not write are the zeros the file system supplies.
/// `None` when no record describes the old output: the caller digests the
/// image whole.
pub(crate) fn update(
    cache: &Path,
    image: &[u8],
    (old_len, old_id): (usize, &[u8]),
    descriptor: Range<usize>,
    dirty: &[Range<usize>],
) -> Option<Vec<u8>> {
    let (len, mut partials) = load(cache)?;
    if len != old_len || old_id.is_empty() || old_id.len() > DIGEST_LEN {
        return None;
    }
    if digest_finish(&partials, len)[..old_id.len()] != *old_id {
        return None;
    }
    let count = image.len().div_ceil(DIGEST_CHUNK);
    // The chunks a change of length leaves whole and in place.
    let kept = if len == image.len() { count } else { len.min(image.len()) / DIGEST_CHUNK };
    let mut written = vec![false; count];
    for range in dirty.iter().chain([&descriptor]).filter(|range| range.start < range.end) {
        let chunks = range.start / DIGEST_CHUNK..range.end.div_ceil(DIGEST_CHUNK).min(count);
        written[chunks].fill(true);
    }
    let fresh: Vec<(usize, DigestPartial)> = (0..count)
        .into_par_iter()
        .filter(|&k| written[k] || k >= kept)
        .map(|k| {
            let start = k * DIGEST_CHUNK;
            let end = image.len().min(start + DIGEST_CHUNK);
            // The room a re-placing patch adds is a hole: hash its zeros
            // rather than fault them in through the mapping.
            let hole = !written[k] && start >= len && end - start == DIGEST_CHUNK;
            (k, if hole { digest_zero_chunk(k) } else { digest_chunk_partial(k, &image[start..end]) })
        })
        .collect();
    partials.resize(count, DigestPartial::default());
    for (k, partial) in fresh {
        partials[k] = partial;
    }
    save(cache, image.len(), &partials);
    Some(digest_finish(&partials, image.len())[..old_id.len()].to_vec())
}

/// Whether piece `k` of a file (`DIGEST_CHUNK` bytes, or the file's last)
/// is what the `len`-byte output with the build ID `id` at `at` has there:
/// by the record's digests, if they finish to that ID. The pieces the ID
/// is in are never vouched for: they were digested as zeros.
pub fn same(
    cache: &Path,
    len: usize,
    (at, id): (usize, &[u8]),
) -> Option<impl Fn(usize, &[u8]) -> bool + Sync + use<>> {
    let (recorded, partials) = load(cache)?;
    let whole = recorded == len && partials.len() == len.div_ceil(DIGEST_CHUNK);
    let finishes = !id.is_empty() && id.len() <= DIGEST_LEN && digest_finish(&partials, len)[..id.len()] == *id;
    let named = at / DIGEST_CHUNK..=(at + id.len().saturating_sub(1)) / DIGEST_CHUNK;
    let same =
        move |k: usize, piece: &[u8]| !named.contains(&k) && partials.get(k) == Some(&digest_chunk_partial(k, piece));
    (whole && finishes).then_some(same)
}

/// Whether a build ID of `len` bytes is this digest's, not a SHA-256.
pub fn covers(len: usize) -> bool {
    len <= DIGEST_LEN
}

/// [`update`], or failing that the digest of the whole `image`, whose chunk
/// digests then become the record. `old_id` is at most a digest long.
pub fn patched(
    cache: &Path,
    image: &[u8],
    old: (usize, &[u8]),
    descriptor: Range<usize>,
    dirty: &[Range<usize>],
) -> Vec<u8> {
    update(cache, image, old, descriptor, dirty).unwrap_or_else(|| {
        let partials = digest_partials(image, 0, image.len().div_ceil(DIGEST_CHUNK));
        save(cache, image.len(), &partials);
        digest_finish(&partials, image.len())[..old.1.len().min(DIGEST_LEN)].to_vec()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_output_digest::build_id_digest;

    fn image(len: usize, seed: usize) -> Vec<u8> {
        (0..len).map(|i| (i.wrapping_mul(31).wrapping_add(seed) ^ (i >> 11)) as u8).collect()
    }

    #[test]
    fn a_piece_is_vouched_for_only_by_the_outputs_own_record() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let at = DIGEST_CHUNK - 7;
        let mut output = image(3 * DIGEST_CHUNK + 99, 3);
        output[at..at + DIGEST_LEN].fill(0);
        let partials = digest_partials(&output, 0, 4);
        let id = digest_finish(&partials, output.len());
        save(&cache, output.len(), &partials);
        let piece = |k: usize| &output[k * DIGEST_CHUNK..output.len().min((k + 1) * DIGEST_CHUNK)];
        let said = same(&cache, output.len(), (at, &id)).unwrap();
        // Not the two pieces the ID is in, nor a piece of other bytes.
        assert_eq!([0, 1, 2, 3].map(|k| said(k, piece(k))), [false, false, true, true]);
        assert!(!said(2, piece(3)) && !said(3, &piece(3)[1..]) && !said(4, piece(3)));
        // Another output's record, or another length's, vouches for nothing.
        assert!(same(&cache, output.len(), (at, &[1; DIGEST_LEN])).is_none());
        assert!(same(&cache, output.len() + 1, (at, &id)).is_none());
    }

    #[test]
    fn a_patch_digests_as_the_whole_image_does() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let descriptor = 700..720;
        let mut old = image(5 * DIGEST_CHUNK + 4321, 7);
        old[descriptor.clone()].fill(0);
        let old_id = build_id_digest(&old);
        save(&cache, old.len(), &digest_partials(&old, 0, old.len().div_ceil(DIGEST_CHUNK)));
        // Same length, shorter and longer; an edit across a chunk boundary.
        let mut ledger = (old.len(), old_id);
        for (len, dirty) in [
            (old.len(), vec![3 * DIGEST_CHUNK - 9..3 * DIGEST_CHUNK + 17, 5..6]),
            (2 * DIGEST_CHUNK + 100, vec![]),
            (
                9 * DIGEST_CHUNK + 5,
                vec![DIGEST_CHUNK + 1..DIGEST_CHUNK + 2, 6 * DIGEST_CHUNK - 3..6 * DIGEST_CHUNK + 3],
            ),
        ] {
            let mut new = old.clone();
            new.resize(len, 0);
            for range in &dirty {
                new[range.clone()].fill(0xc3);
            }
            let id = update(&cache, &new, (ledger.0, &ledger.1[..16]), descriptor.clone(), &dirty).unwrap();
            assert_eq!(id, build_id_digest(&new)[..16]);
            ledger = (new.len(), build_id_digest(&new));
            old = new;
        }
    }

    #[test]
    fn a_record_of_another_image_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let old = image(2 * DIGEST_CHUNK + 9, 3);
        let id = build_id_digest(&old);
        assert_eq!(update(&cache, &old, (old.len(), &id), 0..0, &[]), None);
        assert_eq!(patched(&cache, &old, (old.len(), &id[..8]), 0..0, &[]), id[..8]);
        assert_eq!(update(&cache, &old, (old.len(), &id), 0..0, &[]).unwrap(), id);
        assert_eq!(update(&cache, &old, (old.len() - 1, &id), 0..0, &[]), None);
        assert_eq!(update(&cache, &old, (old.len(), &[0; 20]), 0..0, &[]), None);
        std::fs::write(path(&cache), b"BALDBID1 torn").unwrap();
        assert_eq!(update(&cache, &old, (old.len(), &id), 0..0, &[]), None);
    }
}
