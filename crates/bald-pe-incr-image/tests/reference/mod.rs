#![allow(dead_code)]
//! The output image as a patch sees it: the old file, mapped, under the
//! pages the patch has written. Only those pages are copied, so a patch of
//! a 200 MB image reads and writes what it changes.
use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::BTreeMap;

const PAGE: usize = 4096;

/// An image digest hashes chunks of this many bytes, in parallel; a patch
/// hashes again only the chunks it changed.
const CHUNK: usize = 1 << 20;

fn hash(bytes: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot(bytes)
}

/// Each chunk's hash, for `digest_of` and `Image::digest`.
pub fn chunk_hashes(bytes: &[u8]) -> Vec<u128> {
    if bytes.len() <= CHUNK {
        bytes.chunks(CHUNK).map(hash).collect()
    } else {
        bytes.par_chunks(CHUNK).map(hash).collect()
    }
}

/// An image's digest from its length and chunk hashes: what binds a
/// re-placing state to the image it describes.
pub fn digest_of(len: usize, chunks: &[u128]) -> [u8; 16] {
    let mut bytes = (len as u64).to_le_bytes().to_vec();
    for chunk in chunks {
        bytes.extend_from_slice(&chunk.to_le_bytes());
    }
    hash(&bytes).to_le_bytes()
}

/// `bytes`' digest (`digest_of`).
pub fn digest(bytes: &[u8]) -> [u8; 16] {
    digest_of(bytes.len(), &chunk_hashes(bytes))
}

pub struct Image<'a> {
    base: &'a [u8],
    len: usize,
    pages: BTreeMap<usize, Vec<u8>>,
}

impl<'a> Image<'a> {
    pub fn new(base: &'a [u8]) -> Self {
        Image {
            base,
            len: base.len(),
            pages: BTreeMap::new(),
        }
    }

    /// The unpatched file.
    pub fn base(&self) -> &'a [u8] {
        self.base
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn page(&mut self, index: usize) -> &mut Vec<u8> {
        let (base, len) = (self.base, self.len);
        self.pages.entry(index).or_insert_with(|| {
            let start = index * PAGE;
            let mut page = vec![0; PAGE];
            if start < base.len().min(len) {
                let end = (start + PAGE).min(base.len()).min(len);
                page[..end - start].copy_from_slice(&base[start..end]);
            }
            page
        })
    }

    /// `len` bytes at `at`, as patched so far.
    pub fn read(&self, at: usize, len: usize) -> Option<Cow<'a, [u8]>> {
        let end = at.checked_add(len)?;
        if end > self.len {
            return None;
        }
        let first = at / PAGE;
        let last = end.div_ceil(PAGE);
        if (first..last).all(|p| !self.pages.contains_key(&p)) && end <= self.base.len() {
            return Some(Cow::Borrowed(&self.base[at..end]));
        }
        let mut out = Vec::with_capacity(len);
        let mut pos = at;
        while pos < end {
            let index = pos / PAGE;
            let within = pos % PAGE;
            let take = (PAGE - within).min(end - pos);
            match self.pages.get(&index) {
                Some(page) => out.extend_from_slice(&page[within..within + take]),
                None if pos + take <= self.base.len() => {
                    out.extend_from_slice(&self.base[pos..pos + take])
                }
                None => out.resize(out.len() + take, 0),
            }
            pos += take;
        }
        Some(Cow::Owned(out))
    }

    pub fn write(&mut self, at: usize, bytes: &[u8]) -> Result<(), String> {
        let end = at
            .checked_add(bytes.len())
            .filter(|&end| end <= self.len)
            .ok_or("a patch write is outside the image")?;
        let mut pos = at;
        while pos < end {
            let within = pos % PAGE;
            let take = (PAGE - within).min(end - pos);
            let from = pos - at;
            self.page(pos / PAGE)[within..within + take].copy_from_slice(&bytes[from..from + take]);
            pos += take;
        }
        Ok(())
    }

    pub fn fill(&mut self, at: usize, len: usize, byte: u8) -> Result<(), String> {
        let end = at
            .checked_add(len)
            .filter(|&end| end <= self.len)
            .ok_or("a patch write is outside the image")?;
        let mut pos = at;
        while pos < end {
            let within = pos % PAGE;
            let take = (PAGE - within).min(end - pos);
            self.page(pos / PAGE)[within..within + take].fill(byte);
            pos += take;
        }
        Ok(())
    }

    /// Grow with zeros or shrink the file.
    pub fn resize(&mut self, len: usize) {
        if len < self.len {
            self.pages.retain(|&index, _| index * PAGE < len);
            if let Some(page) = self.pages.get_mut(&(len / PAGE)) {
                page[len % PAGE..].fill(0);
            }
        } else if len > self.len {
            // Bytes past the old end read as zero, and get written below.
            let old = self.len;
            self.len = len;
            let _ = self.fill(old, len - old, 0);
            return;
        }
        self.len = len;
    }

    /// Writes that restored the original page need neither hashing nor I/O.
    pub fn discard_unchanged_pages(&mut self) {
        let (base, len) = (self.base, self.len);
        self.pages.retain(|&index, page| {
            let start = index * PAGE;
            let end = (start + PAGE).min(len);
            base.get(start..end) != Some(&page[..end - start])
        });
    }

    /// Hash disjoint base spans and changed pages without copying a whole
    /// digest chunk into a temporary allocation for a small edit.
    fn patched_chunk_hash(&self, start: usize, end: usize) -> u128 {
        let mut hasher =
            twox_hash::xxhash3_128::RawHasher::new(twox_hash::xxhash3_128::SecretBuffer::default());
        let mut at = start;
        for (&index, page) in self.pages.range(start / PAGE..end.div_ceil(PAGE)) {
            let from = (index * PAGE).max(start);
            if at < from {
                hasher.write(&self.base[at..from]);
            }
            let limit = ((index + 1) * PAGE).min(end);
            hasher.write(&page[from - index * PAGE..limit - index * PAGE]);
            at = limit;
        }
        if at < end {
            hasher.write(&self.base[at..end]);
        }
        hasher.finish_128()
    }

    /// The patched image's digest (`digest_of`), given the unpatched
    /// file's chunk hashes: only chunks the patch changed are read.
    pub fn digest(&self, base_chunks: &[u128]) -> [u8; 16] {
        let count = self.len.div_ceil(CHUNK);
        let chunk = |index: usize| {
            let start = index * CHUNK;
            let end = (start + CHUNK).min(self.len);
            let same_extent = end <= self.base.len()
                && (start + CHUNK).min(self.base.len()) == end
                && base_chunks.len() > index;
            let untouched = self
                .pages
                .range(start / PAGE..end.div_ceil(PAGE))
                .next()
                .is_none();
            if same_extent && untouched {
                base_chunks[index]
            } else {
                self.patched_chunk_hash(start, end)
            }
        };
        let chunks: Vec<u128> = if count <= 1 {
            (0..count).map(chunk).collect()
        } else {
            (0..count).into_par_iter().map(chunk).collect()
        };
        digest_of(self.len, &chunks)
    }

    /// The changed pages as writes, adjacent pages merged, and the length.
    pub fn into_writes(self) -> (Vec<(usize, Vec<u8>)>, usize) {
        let mut writes: Vec<(usize, Vec<u8>)> = Vec::new();
        for (index, page) in self.pages {
            let start = index * PAGE;
            if start >= self.len {
                continue;
            }
            let bytes = &page[..(self.len - start).min(PAGE)];
            match writes.last_mut() {
                Some((at, data)) if *at + data.len() == start && data.len() < 8 << 20 => {
                    data.extend_from_slice(bytes)
                }
                _ => writes.push((start, bytes.to_vec())),
            }
        }
        (writes, self.len)
    }
}

/// Merge overlapping or touching sorted ranges.
pub fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}
