//! The chunk digests behind an output's content-hash build ID, kept beside
//! its relink cache. A patch then digests the chunks it wrote instead of the
//! whole image: hashing a 3 GB debug image again was most of what a small
//! patch of it cost.
//!
//! The record proves nothing by itself. It is used only when its digests
//! finish to the build ID the image carried before the patch, which the
//! relink proof has already tied to the cached link.
use bald_output_digest::{DIGEST_CHUNK, DIGEST_LEN, DigestPartial, digest_finish, digest_partials, digest_updating};
use std::ops::Range;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BALDBID1";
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
/// Before the patch it was `old_len` bytes carrying `old_id`, and the patch
/// changed its length and the bytes in `dirty` at most. `None` when no
/// record describes that output: the caller digests the image whole.
pub fn update(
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
    let rewritten: Vec<Range<usize>> = dirty.iter().cloned().chain([descriptor]).collect();
    let digest = digest_updating(&mut partials, len, image.len(), &rewritten, |buffer, at| {
        let from = usize::try_from(at).ok();
        from.and_then(|from| image.get(from..from.checked_add(buffer.len())?))
            .map(|bytes| buffer.copy_from_slice(bytes))
            .is_some()
    })?;
    save(cache, image.len(), &partials);
    Some(digest[..old_id.len()].to_vec())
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
            (7 * DIGEST_CHUNK + 5, vec![DIGEST_CHUNK + 1..DIGEST_CHUNK + 2, 0..3]),
        ] {
            let mut new = old.clone();
            new.resize(len, 0x5a);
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
