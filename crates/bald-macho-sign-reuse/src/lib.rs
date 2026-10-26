//! Reuse a completed predecessor's SHA-256 slots only after exact page comparison.
use bald_input_cache_format::CacheOutputIdentity;
use bald_input_cache_state::CacheRead;
use bald_macho_types::{CPU_TYPE_ARM64, LC_CODE_SIGNATURE, MH_MAGIC_64};
use rayon::prelude::*;
use std::fs::File;
use std::sync::atomic::{AtomicUsize, Ordering};

const PAGE: usize = 4096;

pub struct Reuse {
    file: File,
    identity: CacheOutputIdentity,
    image: memmap2::Mmap,
    limit: usize,
    hashes: Vec<[u8; 32]>,
    reused: AtomicUsize,
}
impl Reuse {
    /// Only native, local, precise-clock outputs authenticated by the main cache.
    /// This is an optional full-link optimization; no input proof is weakened.
    pub fn open(cache: CacheRead<'_>) -> Option<Self> {
        if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            return None;
        }
        let loaded = cache.loaded()?;
        if !(64 << 10..=128 << 20).contains(&loaded.out_size) {
            return None;
        }
        Self::from_file(File::open(cache.output_path()?).ok()?, loaded.output())
    }
    fn from_file(file: File, identity: CacheOutputIdentity) -> Option<Self> {
        if identity.coarse()
            || bald_input_cache_io::mtime_moves_at_writeback(&file)
            || bald_input_cache_io::output_digest::needed(&file)
            || current(&file)? != identity.with_digest(None)
        {
            return None;
        }
        // SAFETY: read-only predecessor view. Its complete handle identity is
        // checked before and after comparisons, prior to private publication.
        let image = unsafe { memmap2::Mmap::map(&file).ok()? };
        let (limit, hashes) = decode(&image)?;
        let reuse = Self {
            file,
            identity: identity.with_digest(None),
            image,
            limit,
            hashes,
            reused: AtomicUsize::new(0),
        };
        reuse.unchanged().then_some(reuse)
    }
    fn unchanged(&self) -> bool {
        current(&self.file) == Some(self.identity)
    }
    fn cached(&self, page: &[u8], at: usize) -> Option<[u8; 32]> {
        let end = at.checked_add(PAGE)?.min(self.limit);
        (end.checked_sub(at)? == page.len() && self.image.get(at..end) == Some(page))
            .then(|| self.hashes.get(at / PAGE).copied())
            .flatten()
    }
    pub fn reused(&self) -> usize {
        self.reused.load(Ordering::Relaxed)
    }
    /// `base` is the aligned file offset of the already final image tail. A
    /// changed extent or any predecessor mutation takes the ordinary SHA path.
    pub fn page_hashes(&self, bytes: &[u8], base: usize) -> Vec<[u8; 32]> {
        if !base.is_multiple_of(PAGE) || !self.unchanged() {
            return bald_macho_sign::page_hashes(bytes);
        }
        // Do not fault every predecessor page when the body was replaced.
        // Sampling only declines reuse; every reused page still compares fully.
        let count = bytes.len().div_ceil(PAGE);
        if count >= 256
            && !(1..=5).any(|sample| {
                let start = (count - 1) * sample / 6 * PAGE;
                let end = (start + PAGE).min(bytes.len());
                base.checked_add(start)
                    .and_then(|at| self.cached(&bytes[start..end], at))
                    .is_some()
            })
        {
            return bald_macho_sign::page_hashes(bytes);
        }
        let pages: Vec<_> = bytes
            .par_chunks(PAGE)
            .enumerate()
            .map(|(index, page)| {
                let old = base
                    .checked_add(index * PAGE)
                    .and_then(|at| self.cached(page, at));
                old.map_or_else(
                    || (bald_macho_sign::code_page_hash(page), false),
                    |hash| (hash, true),
                )
            })
            .collect();
        if !self.unchanged() {
            return bald_macho_sign::page_hashes(bytes);
        }
        self.reused.fetch_add(
            pages.iter().filter(|(_, reused)| *reused).count(),
            Ordering::Relaxed,
        );
        pages.into_iter().map(|(hash, _)| hash).collect()
    }
}
fn current(file: &File) -> Option<CacheOutputIdentity> {
    let (metadata, identity) = bald_input_cache_io::stat_file_with_metadata(file)?;
    metadata
        .is_file()
        .then(|| CacheOutputIdentity::of(&metadata, identity))
}
fn le(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn be(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn decode(image: &[u8]) -> Option<(usize, Vec<[u8; 32]>)> {
    if le(image, 0)? != MH_MAGIC_64 || le(image, 4)? != CPU_TYPE_ARM64 as u32 {
        return None;
    }
    let end = 32usize.checked_add(le(image, 20)? as usize)?;
    let mut at = 32usize;
    let mut signature = None;
    for _ in 0..le(image, 16)? {
        let command = image.get(at..end)?;
        let size = le(command, 4)? as usize;
        if size < 8 || !size.is_multiple_of(8) {
            return None;
        }
        if le(command, 0)? == LC_CODE_SIGNATURE {
            if signature.is_some() || size != 16 {
                return None;
            }
            let start = le(command, 8)? as usize;
            let len = le(command, 12)? as usize;
            signature = Some((start, start.checked_add(len)?));
        }
        at = at.checked_add(size)?;
        if at > end {
            return None;
        }
    }
    if at != end {
        return None;
    }
    let (limit, finish) = signature?;
    let blob = image.get(limit..finish)?;
    if limit < end
        || be(blob, 0)? != 0xfade_0cc0
        || be(blob, 4)? as usize != blob.len()
        || be(blob, 8)? != 1
        || be(blob, 12)? != 0
    {
        return None;
    }
    let directory = blob.get(be(blob, 16)? as usize..)?;
    if be(directory, 0)? != 0xfade_0c02
        || be(directory, 4)? as usize != directory.len()
        || directory.get(36..40)? != [32, 2, 0, 12]
        || be(directory, 32)? as usize != limit
    {
        return None;
    }
    let count = be(directory, 28)? as usize;
    if count != limit.div_ceil(PAGE) {
        return None;
    }
    let start = be(directory, 16)? as usize;
    let end = start.checked_add(count.checked_mul(32)?)?;
    if start < 88 {
        return None;
    }
    let hashes = directory.get(start..end)?.as_chunks::<32>().0.to_vec();
    Some((limit, hashes))
}

#[cfg(test)]
mod tests;
