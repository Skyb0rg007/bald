//! MSF page allocation, including large PDBs and reserved free-page maps.
use super::{push32, put32};
use crate::types::u32_at;
use anyhow::{Context, Result, ensure};
use bald_error::implementation::integer_context as int_context;
use rayon::prelude::*;

use bald_pdb_msf_write::write::{
    BLOCK_SIZES, SIGNATURE, allocate_blocks, choose_block_size, write_msf,
};

/// Checked MSF reader for compiler type-server PDBs. A stream is gathered only
/// when requested; absent streams remain distinct from present empty streams.
pub struct Reader<'a> {
    bytes: &'a [u8],
    block_size: usize,
    streams: Vec<Option<(usize, Vec<u32>)>>,
}

pub struct PagePatch {
    pub writes: Vec<(usize, Vec<u8>)>,
}

/// Per stream, byte ranges its replacement is known to share with the
/// stream as it was: pages wholly inside one are not compared.
pub type Kept = std::collections::BTreeMap<usize, Vec<std::ops::Range<usize>>>;

/// Query pages in increasing order. The producer supplies sorted ranges;
/// normalize other callers once, without joining partial-page ranges.
fn kept_pages(kept: &Kept, stream: usize, block_size: usize) -> impl FnMut(usize) -> bool + '_ {
    let ranges = kept.get(&stream).map(Vec::as_slice).unwrap_or_default();
    let ranges = if ranges.is_sorted_by_key(|r| r.start) {
        std::borrow::Cow::Borrowed(ranges)
    } else {
        let mut sorted = ranges.to_vec();
        sorted.sort_unstable_by_key(|r| r.start);
        std::borrow::Cow::Owned(sorted)
    };
    let mut first = 0;
    move |page| {
        let start = page * block_size;
        let end = start + block_size;
        while first < ranges.len() && ranges[first].end < end {
            first += 1;
        }
        first < ranges.len() && ranges[first].start <= start
    }
}

/// How `Reader::write_back` changed the file.
pub struct WriteBack {
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
    /// Whether the whole file was rewritten.
    pub repacked: bool,
    /// Which way: "pages", "grow" or "repack".
    pub how: &'static str,
}

/// Which of `blocks` pages are in use: the superblock, every interval's
/// free-page maps, the directory's block map, the directory and `streams`.
fn owned_pages<'p>(
    blocks: usize,
    bs: usize,
    map: u32,
    directory: &[u32],
    streams: impl Iterator<Item = &'p u32>,
) -> Vec<bool> {
    // Reader::new accepts only power-of-two block sizes.
    debug_assert!(bs.is_power_of_two());
    let mut owned: Vec<bool> = (0..blocks)
        .map(|page| page == 0 || matches!(page & (bs - 1), 1 | 2))
        .collect();
    for page in std::iter::once(map)
        .chain(directory.iter().copied())
        .chain(streams.copied())
    {
        if let Some(used) = owned.get_mut(page as usize) {
            *used = true;
        }
    }
    owned
}

impl<'a> Reader<'a> {
    /// Replace `updates` in the file: in their own pages if they fit, else
    /// (with `grow`) in new pages at its end, else by repacking it.
    pub fn write_back(
        &self,
        updates: std::collections::BTreeMap<usize, Vec<u8>>,
        requested: Option<u32>,
        grow: bool,
        kept: &Kept,
    ) -> Result<WriteBack> {
        if let Some(patch) = self.patch_streams_kept(&updates, requested, kept)? {
            return Ok(WriteBack {
                writes: patch.writes,
                len: self.bytes.len(),
                repacked: false,
                how: "pages",
            });
        }
        if grow && let Some((patch, len)) = self.grow_streams_kept(&updates, requested, kept)? {
            return Ok(WriteBack {
                writes: patch.writes,
                len,
                repacked: false,
                how: "grow",
            });
        }
        let all = self.replace_streams(updates)?;
        let mut output = Vec::new();
        write_msf(
            &all,
            requested.map(|n| n as usize),
            &mut |size, populate| {
                output.resize(size, 0);
                populate(&mut output)
            },
        )?;
        Ok(WriteBack {
            len: output.len(),
            writes: vec![(0, output)],
            repacked: true,
            how: "repack",
        })
    }

    pub fn replace_streams(
        &self,
        mut updates: std::collections::BTreeMap<usize, Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>> {
        // Updates past the last stream add streams; any gap is empty.
        let count = updates
            .keys()
            .next_back()
            .map_or(0, |&last| last + 1)
            .max(self.streams.len());
        (0..count)
            .map(|i| {
                if i >= self.streams.len() {
                    return Ok(updates.remove(&i).unwrap_or_default());
                }
                if let Some(data) = updates.remove(&i) {
                    Ok(data)
                } else {
                    self.stream(i)?.context("absent incremental MSF stream")
                }
            })
            .collect()
    }
    /// A logical size change needs no repacking when every stream keeps its
    /// page count and the normal writer still chooses this page size.
    pub fn patch_streams(
        &self,
        updates: &std::collections::BTreeMap<usize, Vec<u8>>,
        requested: Option<u32>,
    ) -> Result<Option<PagePatch>> {
        self.patch_streams_kept(updates, requested, &Kept::new())
    }

    fn patch_streams_kept(
        &self,
        updates: &std::collections::BTreeMap<usize, Vec<u8>>,
        requested: Option<u32>,
        kept: &Kept,
    ) -> Result<Option<PagePatch>> {
        let mut sizes = self
            .streams
            .iter()
            .map(|s| s.as_ref().map(|s| s.0).context("absent PDB stream"))
            .collect::<Result<Vec<_>>>()?;
        // New streams need a new directory: the growing path writes one.
        if updates.keys().any(|&i| i >= sizes.len()) {
            return Ok(None);
        }
        for (&i, data) in updates {
            let old = sizes.get_mut(i).context("missing replacement stream")?;
            if old.div_ceil(self.block_size) != data.len().div_ceil(self.block_size) {
                return Ok(None);
            }
            *old = data.len();
        }
        let chosen = if let Some(size) = requested {
            size as usize
        } else {
            choose_block_size(&sizes)?
        };
        if chosen != self.block_size {
            return Ok(None);
        }
        let mut writes: Vec<(usize, Vec<u8>)> = Vec::new();
        for (&i, data) in updates {
            let (old_len, pages) = self.streams[i].as_ref().unwrap();
            let mut is_kept = kept_pages(kept, i, self.block_size);
            for (n, (&page, chunk)) in pages.iter().zip(data.chunks(self.block_size)).enumerate() {
                if is_kept(n) {
                    continue;
                }
                let at = page as usize * self.block_size;
                let old = &self.bytes[at..at + self.block_size];
                if old[..chunk.len()] == *chunk && old[chunk.len()..].iter().all(|&b| b == 0) {
                    continue;
                }
                // Global type remapping may dirty many adjacent symbol pages.
                // Bound allocations while avoiding a Windows write per page.
                if let Some((start, data)) = writes.last_mut()
                    && *start + data.len() == at
                    && data.len() <= (1 << 20) - self.block_size
                {
                    let size = data.len() + self.block_size;
                    data.extend_from_slice(chunk);
                    data.resize(size, 0);
                } else {
                    let mut replacement = vec![0; self.block_size];
                    replacement[..chunk.len()].copy_from_slice(chunk);
                    writes.push((at, replacement));
                }
            }
            if *old_len != data.len() {
                let offset = 4 + i * 4;
                let map = u32_at(self.bytes, 52)? as usize * self.block_size;
                let page = u32_at(self.bytes, map + (offset / self.block_size) * 4)? as usize;
                let at = page * self.block_size + offset % self.block_size;
                writes.push((at, u32::try_from(data.len())?.to_le_bytes().to_vec()));
            }
        }
        writes.sort_unstable_by_key(|w| w.0);
        Ok(Some(PagePatch { writes }))
    }
    /// Replace streams whose page counts change without repacking: each
    /// keeps its pages and grows onto new ones, and a new directory and
    /// block map follow them. New pages are those the file holds but its
    /// directory does not use (what earlier growth left), then ones
    /// appended to it; the pages this growth leaves (a shrunk stream's
    /// tail, the old directory and map) are marked free for the next. Returns
    /// the writes and the file's new length, or `None` if the page size
    /// would change.
    pub fn grow_streams(
        &self,
        updates: &std::collections::BTreeMap<usize, Vec<u8>>,
        requested: Option<u32>,
    ) -> Result<Option<(PagePatch, usize)>> {
        self.grow_streams_kept(updates, requested, &Kept::new())
    }

    fn grow_streams_kept(
        &self,
        updates: &std::collections::BTreeMap<usize, Vec<u8>>,
        requested: Option<u32>,
        kept: &Kept,
    ) -> Result<Option<(PagePatch, usize)>> {
        let bs = self.block_size;
        if requested.is_some_and(|size| size as usize != bs) {
            return Ok(None);
        }
        let old_blocks = self.bytes.len() / bs;
        let mut next =
            u32::try_from(old_blocks).map_err(|e| int_context(e, "PDB block count exceeds u32"))?;
        // The pages the old directory leaves unused, lowest first. They are
        // reused, not the pages it uses: an interrupted write leaves the old
        // directory and what it names intact.
        let old_map = u32_at(self.bytes, 52)?;
        let old_directory = (0..(u32_at(self.bytes, 44)? as usize).div_ceil(bs))
            .map(|i| u32_at(self.bytes, old_map as usize * bs + i * 4))
            .collect::<Result<Vec<u32>>>()?;
        let old_streams = self.streams.iter().flatten().flat_map(|(_, list)| list);
        let old_owned = owned_pages(old_blocks, bs, old_map, &old_directory, old_streams);
        let mut spare: Vec<u32> = (0..old_blocks as u32)
            .rev()
            .filter(|&page| !old_owned[page as usize])
            .collect();
        let mut take = |next: &mut u32, count: usize| -> Result<Vec<u32>> {
            let reused = count.min(spare.len());
            let mut pages = spare.split_off(spare.len() - reused);
            pages.reverse();
            let rest = u32::try_from(count - reused)
                .map_err(|e| int_context(e, "PDB stream too large"))?;
            pages.extend(allocate_blocks(next, rest, bs)?);
            Ok(pages)
        };
        // Most streams retain their page lists. Borrow them until an update
        // actually changes one, rather than cloning every list up front.
        let mut streams: Vec<_> = self
            .streams
            .iter()
            .map(|stream| {
                stream
                    .as_ref()
                    .map(|(size, pages)| (*size, std::borrow::Cow::Borrowed(pages.as_slice())))
            })
            .collect();
        // Updates past the last stream add streams; any gap is empty.
        if let Some(&last) = updates.keys().next_back()
            && last >= streams.len()
        {
            streams.resize(last + 1, Some((0, std::borrow::Cow::Borrowed(&[]))));
        }
        let mut pages: std::collections::BTreeMap<usize, Vec<u8>> =
            std::collections::BTreeMap::new();
        for (&i, data) in updates {
            let (size, list) = streams
                .get_mut(i)
                .and_then(Option::as_mut)
                .context("missing replacement stream")?;
            let list = list.to_mut();
            let count = data.len().div_ceil(bs);
            if count > list.len() {
                list.extend(take(&mut next, count - list.len())?);
            }
            list.truncate(count);
            *size = data.len();
            let mut is_kept = kept_pages(kept, i, bs);
            for (n, (&page, chunk)) in list.iter().zip(data.chunks(bs)).enumerate() {
                if is_kept(n) {
                    continue;
                }
                let at = page as usize * bs;
                let old = self.bytes.get(at..at + bs);
                if old.is_some_and(|old| {
                    old[..chunk.len()] == *chunk && old[chunk.len()..].iter().all(|&b| b == 0)
                }) {
                    continue;
                }
                let mut page_bytes = vec![0; bs];
                page_bytes[..chunk.len()].copy_from_slice(chunk);
                pages.insert(page as usize, page_bytes);
            }
        }
        let mut directory = Vec::new();
        push32(&mut directory, u32::try_from(streams.len())?);
        for stream in &streams {
            push32(
                &mut directory,
                stream
                    .as_ref()
                    .map_or(Ok(u32::MAX), |s| u32::try_from(s.0))?,
            );
        }
        for (_, list) in streams.iter().flatten() {
            for &page in list.iter() {
                push32(&mut directory, page);
            }
        }
        let directory_count = directory.len().div_ceil(bs);
        ensure!(
            directory_count <= bs / 4,
            "PDB stream directory is too large for one block map"
        );
        let directory_blocks = take(&mut next, directory_count)?;
        let map = take(&mut next, 1)?[0];
        let mut map_bytes = vec![0; bs];
        for (i, (&block, chunk)) in directory_blocks
            .iter()
            .zip(directory.chunks(bs))
            .enumerate()
        {
            let mut page_bytes = vec![0; bs];
            page_bytes[..chunk.len()].copy_from_slice(chunk);
            pages.insert(block as usize, page_bytes);
            put32(&mut map_bytes, i * 4, block);
        }
        pages.insert(map as usize, map_bytes);
        let blocks = next as usize;
        let new_streams = streams.iter().flatten().flat_map(|(_, list)| list.iter());
        let owned = owned_pages(blocks, bs, map, &directory_blocks, new_streams);
        // Free-page maps: every interval's two reserved pages exist, each
        // page in use is marked used and every other page free.
        let fpm = |page: usize, pages: &mut std::collections::BTreeMap<usize, Vec<u8>>| {
            pages.entry(page).or_insert_with(|| {
                if page < old_blocks {
                    self.bytes[page * bs..(page + 1) * bs].to_vec()
                } else {
                    vec![0xff; bs]
                }
            });
        };
        for interval in (0..blocks).step_by(bs).filter(|&i| i + 2 >= old_blocks) {
            for slot in [1, 2] {
                if interval + slot < blocks && interval + slot >= old_blocks {
                    fpm(interval + slot, &mut pages);
                }
            }
        }
        // A byte of the map at a time: eight pages.
        for (index, eight) in owned.chunks(8).enumerate() {
            let at = index % bs;
            for slot in [1, 2] {
                let map_block = index / bs * bs + slot;
                let old = if map_block < old_blocks {
                    self.bytes[map_block * bs + at]
                } else {
                    0xff
                };
                let new = eight.iter().enumerate().fold(old, |byte, (bit, &used)| {
                    if used {
                        byte & !(1 << bit)
                    } else {
                        byte | 1 << bit
                    }
                });
                if new != old || map_block >= old_blocks {
                    fpm(map_block, &mut pages);
                    pages.get_mut(&map_block).unwrap()[at] = new;
                }
            }
        }
        let mut header = self.bytes[..bs].to_vec();
        put32(&mut header, 40, next);
        put32(&mut header, 44, u32::try_from(directory.len())?);
        put32(&mut header, 52, map);
        let mut writes: Vec<(usize, Vec<u8>)> = Vec::new();
        for (page, bytes) in pages {
            let at = page * bs;
            match writes.last_mut() {
                Some((start, data)) if *start + data.len() == at && data.len() < 1 << 20 => {
                    data.extend_from_slice(&bytes)
                }
                _ => writes.push((at, bytes)),
            }
        }
        // The header last, alone: until it switches to the new directory,
        // the old one and its map are what the file names.
        writes.push((0, header));
        Ok(Some((PagePatch { writes }, blocks * bs)))
    }

    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        ensure!(
            bytes.get(..32) == Some(SIGNATURE),
            "unsupported type-server MSF signature"
        );
        let block_size = u32_at(bytes, 32)? as usize;
        ensure!(BLOCK_SIZES.contains(&block_size), "invalid MSF block size");
        let blocks = u32_at(bytes, 40)? as usize;
        ensure!(
            blocks.checked_mul(block_size) == Some(bytes.len()),
            "MSF file size does not match block count"
        );
        let size = u32_at(bytes, 44)? as usize;
        let count = size.div_ceil(block_size);
        ensure!(
            count <= block_size / 4,
            "MSF directory block map exceeds one block"
        );
        let map = u32_at(bytes, 52)? as usize;
        ensure!(map < blocks, "MSF directory map block is out of range");
        let mut directory = Vec::with_capacity(size);
        for i in 0..count {
            let block = u32_at(bytes, map * block_size + i * 4)? as usize;
            ensure!(block < blocks, "MSF directory block is out of range");
            let length = (size - directory.len()).min(block_size);
            directory.extend_from_slice(&bytes[block * block_size..block * block_size + length]);
        }
        let streams_count = u32_at(&directory, 0)? as usize;
        ensure!(
            streams_count <= directory.len().saturating_sub(4) / 4,
            "truncated MSF stream sizes"
        );
        let mut at = 4 + streams_count * 4;
        let mut streams = Vec::with_capacity(streams_count);
        for i in 0..streams_count {
            let size = u32_at(&directory, 4 + i * 4)?;
            if size == u32::MAX {
                streams.push(None);
                continue;
            }
            let count = (size as usize).div_ceil(block_size);
            ensure!(
                count <= directory.len().saturating_sub(at) / 4,
                "truncated MSF stream block list"
            );
            let mut pages = Vec::with_capacity(count);
            for _ in 0..count {
                let block = u32_at(&directory, at)?;
                ensure!(
                    (block as usize) < blocks,
                    "MSF stream block is out of range"
                );
                pages.push(block);
                at += 4;
            }
            streams.push(Some((size as usize, pages)));
        }
        ensure!(
            at == directory.len(),
            "unexpected MSF directory trailing bytes"
        );
        Ok(Self {
            bytes,
            block_size,
            streams,
        })
    }

    /// How many streams the file has.
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn info_guid_offset(&self) -> Option<usize> {
        let (size, pages) = self.streams.get(1)?.as_ref()?;
        if *size < 28 {
            return None;
        }
        Some(*pages.first()? as usize * self.block_size + 12)
    }

    pub fn ranges_from_end(
        &self,
        stream: usize,
        from_end: usize,
        len: usize,
    ) -> Option<Vec<(usize, usize)>> {
        let (size, pages) = self.streams.get(stream)?.as_ref()?;
        let mut at = size.checked_sub(from_end)?;
        if at.checked_add(len)? > *size {
            return None;
        }
        let mut remaining = len;
        let mut ranges = Vec::new();
        while remaining != 0 {
            let offset = at % self.block_size;
            let length = remaining.min(self.block_size - offset);
            let page = *pages.get(at / self.block_size)? as usize;
            ranges.push((page * self.block_size + offset, length));
            at += length;
            remaining -= length;
        }
        Some(ranges)
    }

    /// Patching requires exclusive page ownership, including MSF metadata.
    pub fn unaliased(&self) -> Option<()> {
        let mut used = vec![false; self.bytes.len() / self.block_size];
        for (page, mark) in used.iter_mut().enumerate() {
            *mark = page == 0 || matches!(page % self.block_size, 1 | 2);
        }
        let mut claim = |page: usize| -> Option<()> {
            let mark = used.get_mut(page)?;
            if *mark {
                return None;
            }
            *mark = true;
            Some(())
        };
        let map = u32_at(self.bytes, 52).ok()? as usize;
        claim(map)?;
        let size = u32_at(self.bytes, 44).ok()? as usize;
        for i in 0..size.div_ceil(self.block_size) {
            claim(u32_at(self.bytes, map * self.block_size + i * 4).ok()? as usize)?;
        }
        for (_, pages) in self.streams.iter().flatten() {
            for &page in pages {
                claim(page as usize)?;
            }
        }
        Some(())
    }

    pub fn stream(&self, index: usize) -> Result<Option<Vec<u8>>> {
        let Some(Some((size, pages))) = self.streams.get(index) else {
            return Ok(None);
        };
        // Type and symbol streams run to hundreds of MiB: gather them in parallel.
        if *size >= 4 << 20 {
            let mut out = Vec::<u8>::with_capacity(*size);
            // Every block size divides 128 KiB. Schedule bounded runs rather
            // than one job/copy per page; ordinary PDB streams are contiguous
            // except at the reserved free-page maps.
            let group = (128 << 10) / self.block_size;
            out.spare_capacity_mut()[..*size]
                .par_chunks_mut(group * self.block_size)
                .zip(pages.par_chunks(group))
                .for_each(|(chunk, pages)| {
                    let mut first = 0;
                    while first < pages.len() {
                        let mut end = first + 1;
                        while end < pages.len() && pages[end] == pages[end - 1] + 1 {
                            end += 1;
                        }
                        let start = first * self.block_size;
                        let len = (end * self.block_size).min(chunk.len()) - start;
                        let at = pages[first] as usize * self.block_size;
                        let source = &self.bytes[at..at + len];
                        // SAFETY: Reader::new checked every source page. The
                        // run ends at a gap or this group's last page. Rayon
                        // lends disjoint destination chunks, and `len` is
                        // bounded by this chunk, including a partial last page.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                source.as_ptr(),
                                chunk[start..].as_mut_ptr().cast::<u8>(),
                                len,
                            );
                        }
                        first = end;
                    }
                });
            // SAFETY: construction checked exactly ceil(size/block_size)
            // pages. The joined jobs initialized every byte of 0..size once.
            unsafe { out.set_len(*size) };
            return Ok(Some(out));
        }
        let mut out = Vec::with_capacity(*size);
        for &page in pages {
            let at = page as usize * self.block_size;
            let length = (*size - out.len()).min(self.block_size);
            out.extend_from_slice(&self.bytes[at..at + length]);
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_owned(blocks: usize, size: usize, pages: &[u32]) -> Vec<bool> {
        let mut flags = vec![false; blocks];
        for page in std::iter::once(0)
            .chain((1..blocks).step_by(size))
            .chain((2..blocks).step_by(size))
            .chain([3, 4, 6, 8])
            .chain(pages.iter().map(|&p| p as usize))
        {
            if let Some(flag) = flags.get_mut(page) {
                *flag = true;
            }
        }
        flags
    }

    #[test]
    fn owned_page_mask_matches_stride_reference() {
        for size in BLOCK_SIZES {
            for blocks in [0, 1, 2, 3, 16, size - 1, size, size + 3, 65536] {
                let mut pages: Vec<_> = (0..blocks).step_by(17).map(|p| p as u32).collect();
                pages.extend([0, 2, 3, u32::MAX]);
                assert_eq!(
                    owned_pages(blocks, size, 3, &[4, 6, 8], pages.iter()),
                    reference_owned(blocks, size, &pages)
                );
            }
        }
    }

    #[test]
    #[ignore = "component performance measurement"]
    fn benchmark_owned_pages() {
        use std::{hint::black_box, time::Instant};
        for size in [512, 4096, 32768] {
            for (blocks, iterations) in [
                (0, 10000),
                (1, 10000),
                (16, 5000),
                (4096, 100),
                (65536, 20),
                (1048576, 5),
            ] {
                for dense in [false, true] {
                    let pages: Vec<_> = if dense {
                        (0..blocks as u32).collect()
                    } else {
                        Vec::new()
                    };
                    let expected = reference_owned(blocks, size, &pages);
                    assert_eq!(
                        owned_pages(blocks, size, 3, &[4, 6, 8], pages.iter()),
                        expected
                    );
                    let fingerprint = expected.iter().fold(0u64, |h, &used| {
                        h.wrapping_mul(31).wrapping_add(used.into())
                    });
                    let start = Instant::now();
                    for _ in 0..iterations {
                        black_box(owned_pages(
                            black_box(blocks),
                            black_box(size),
                            3,
                            black_box(&[4, 6, 8]),
                            black_box(&pages).iter(),
                        ));
                    }
                    let ns = start.elapsed().as_nanos();
                    println!(
                        "BENCH {{\"case\":\"{size}-{blocks}-{dense}\",\"iterations\":{iterations},\"ns\":{ns},\"blocks\":{blocks},\"block_size\":{size},\"fingerprint\":{fingerprint}}}"
                    );
                }
            }
        }
    }

    #[test]
    fn grown_streams_read_back_and_keep_the_others() {
        let streams: Vec<Vec<u8>> = (0..6u8)
            .map(|i| vec![i; 3000 + usize::from(i) * 700])
            .collect();
        let mut file = bald_pdb_msf_write::write::build_msf_with_block_size(&streams, 512).unwrap();
        for round in 0..3u8 {
            let reader = super::Reader::new(&file).unwrap();
            let mut updates = std::collections::BTreeMap::new();
            // Grow one stream across many pages and an FPM interval, shrink another.
            updates.insert(
                2usize,
                vec![0x40 + round; 300_000 + usize::from(round) * 50_000],
            );
            updates.insert(4usize, vec![0x60 + round; 100]);
            let (patch, len) = reader.grow_streams(&updates, None).unwrap().unwrap();
            let mut next = file.clone();
            next.resize(len.max(next.len()), 0);
            for (at, bytes) in patch.writes {
                next[at..at + bytes.len()].copy_from_slice(&bytes);
            }
            next.truncate(len);
            let reader = super::Reader::new(&next).unwrap();
            for (i, stream) in streams.iter().enumerate().take(6) {
                let expected = updates.get(&i).unwrap_or(stream).clone();
                assert_eq!(
                    reader.stream(i).unwrap().unwrap(),
                    expected,
                    "round {round} stream {i}"
                );
            }
            file = next;
        }
    }

    /// A grown file's header is written last, alone, so a write cut short
    /// before it leaves the old header naming the old directory, intact.
    #[test]
    fn growth_switches_the_header_last() {
        let streams: Vec<Vec<u8>> = (0..6u8).map(|i| vec![i; 3000]).collect();
        let file = build_msf_with_block_size(&streams, 512).unwrap();
        let reader = Reader::new(&file).unwrap();
        let updates = std::collections::BTreeMap::from([(2usize, vec![9; 20_000])]);
        let (patch, len) = reader.grow_streams(&updates, None).unwrap().unwrap();
        let (last, rest) = patch.writes.split_last().unwrap();
        assert_eq!((last.0, last.1.len()), (0, 512));
        assert!(rest.iter().all(|(at, _)| *at >= 512));
        let mut cut = file.clone();
        cut.resize(len.max(cut.len()), 0);
        for (at, bytes) in rest {
            cut[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
        cut.truncate(file.len());
        let reader = Reader::new(&cut).unwrap();
        for i in [0, 1, 3, 4, 5] {
            assert_eq!(reader.stream(i).unwrap().unwrap(), streams[i], "stream {i}");
        }
    }

    /// Growth after growth reuses the pages earlier ones left, so a file
    /// patched over and over stops growing, and its free-page map marks
    /// exactly the pages in use.
    #[test]
    fn repeated_growth_reuses_the_pages_it_leaves() {
        // Stream 0 spans more pages than one free-page-map page covers.
        let mut streams: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i; 900]).collect();
        streams[0] = vec![5; 512 * 4200];
        let mut file = build_msf_with_block_size(&streams, 512).unwrap();
        let mut lens = Vec::new();
        for round in 0..30usize {
            let reader = Reader::new(&file).unwrap();
            let updates = std::collections::BTreeMap::from([
                (2usize, vec![round as u8; 3000 + (round % 2) * 4000]),
                (7usize, vec![1; 600 + (round % 3) * 900]),
            ]);
            let (patch, len) = reader.grow_streams(&updates, None).unwrap().unwrap();
            file.resize(len.max(file.len()), 0);
            for (at, bytes) in patch.writes {
                file[at..at + bytes.len()].copy_from_slice(&bytes);
            }
            file.truncate(len);
            let reader = Reader::new(&file).unwrap();
            reader.unaliased().unwrap();
            assert_eq!(reader.stream(2).unwrap().unwrap(), updates[&2]);
            assert_eq!(reader.stream(7).unwrap().unwrap(), updates[&7]);
            assert_eq!(reader.stream(9).unwrap().unwrap(), streams[9]);
            let map = u32_at(&file, 52).unwrap();
            let directory: Vec<u32> = (0..(u32_at(&file, 44).unwrap() as usize).div_ceil(512))
                .map(|i| u32_at(&file, map as usize * 512 + i * 4).unwrap())
                .collect();
            let pages = reader.streams.iter().flatten().flat_map(|(_, list)| list);
            let owned = owned_pages(file.len() / 512, 512, map, &directory, pages);
            for (page, &used) in owned.iter().enumerate() {
                for slot in [1, 2] {
                    let byte = file[(page / 4096 * 512 + slot) * 512 + page % 4096 / 8];
                    assert_eq!(
                        byte >> (page % 8) & 1 == 0,
                        used,
                        "round {round} page {page}"
                    );
                }
            }
            lens.push(len);
        }
        assert_eq!(lens[29], lens[9], "{lens:?}");
    }

    use bald_pdb_msf_write::write::build_msf_with_block_size;

    #[test]
    fn stream_growth_within_allocated_pages_matches_the_full_writer() {
        for block in [512, 4096] {
            // At 512 bytes the second updated size field is on a later
            // directory page, so directory addressing is tested too.
            let mut streams = vec![vec![7; block + 19]; 140];
            let mut pdb = build_msf_with_block_size(&streams, block).unwrap();
            for len in [block + 300, block + 1, block + 19] {
                let updates =
                    std::collections::BTreeMap::from([(0, vec![3; len]), (139, vec![5; len])]);
                let reader = Reader::new(&pdb).unwrap();
                reader.unaliased().unwrap();
                let patch = reader
                    .patch_streams(&updates, Some(block as u32))
                    .unwrap()
                    .unwrap();
                for (at, data) in patch.writes {
                    pdb[at..at + data.len()].copy_from_slice(&data);
                }
                for (i, data) in updates {
                    streams[i] = data;
                }
                assert_eq!(pdb, build_msf_with_block_size(&streams, block).unwrap());
            }
            let update = std::collections::BTreeMap::from([(0, vec![0; block * 3])]);
            assert!(
                Reader::new(&pdb)
                    .unwrap()
                    .patch_streams(&update, Some(block as u32))
                    .unwrap()
                    .is_none()
            );
            if block == 4096 {
                assert!(
                    Reader::new(&pdb)
                        .unwrap()
                        .patch_streams(&std::collections::BTreeMap::new(), None)
                        .unwrap()
                        .is_some()
                );
            }
        }
    }

    #[test]
    fn contiguous_page_writes_batch_without_crossing_free_page_maps() {
        for block in [512, 4096] {
            let before = vec![vec![7; block * (block + 5)]];
            let mut pdb = build_msf_with_block_size(&before, block).unwrap();
            let after = vec![vec![9; before[0].len()]];
            let updates = std::collections::BTreeMap::from([(0, after[0].clone())]);
            let reader = Reader::new(&pdb).unwrap();
            reader.unaliased().unwrap();
            let patch = reader
                .patch_streams(&updates, Some(block as u32))
                .unwrap()
                .unwrap();
            assert!(patch.writes.len() < 32);
            assert!(patch.writes.iter().all(|(_, b)| b.len() <= 1 << 20));
            for (at, bytes) in patch.writes {
                pdb[at..at + bytes.len()].copy_from_slice(&bytes);
            }
            assert_eq!(pdb, build_msf_with_block_size(&after, block).unwrap());
        }
    }

    #[test]
    fn patch_ranges_cross_pages_and_reject_aliases() {
        for block in [512, 4096, 32768] {
            let payload: Vec<_> = (0..block * 3).map(|i| i as u8).collect();
            let mut pdb = build_msf_with_block_size(&[vec![], payload.clone()], block).unwrap();
            let reader = Reader::new(&pdb).unwrap();
            assert!(reader.unaliased().is_some());
            let ranges = reader
                .ranges_from_end(1, payload.len() - block + 7, block + 19)
                .unwrap();
            assert!(ranges.len() >= 2);
            let copied: Vec<_> = ranges
                .iter()
                .flat_map(|&(at, len)| pdb[at..at + len].iter().copied())
                .collect();
            assert_eq!(copied, payload[block - 7..block * 2 + 12]);
            assert!(reader.ranges_from_end(1, payload.len() + 1, 1).is_none());
            assert!(reader.ranges_from_end(1, 4, 5).is_none());
            // Alias two pages of the module in an otherwise valid directory.
            let map = u32_at(&pdb, 52).unwrap() as usize;
            let directory = u32_at(&pdb, map * block).unwrap() as usize * block;
            let first = u32_at(&pdb, directory + 12).unwrap();
            put32(&mut pdb, directory + 16, first);
            assert!(Reader::new(&pdb).unwrap().unaliased().is_none());
        }
    }

    #[test]
    fn parallel_msf_pages_match_scalar_across_free_page_map_boundaries() {
        let streams = vec![
            Vec::new(),
            vec![7],
            vec![3; 117],
            (0..64 * 1024 * 1024 + 8197)
                .map(|i| (i as u8).wrapping_mul(37))
                .collect(),
        ];
        let serial = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap()
            .install(|| build_msf_with_block_size(&streams, 4096).unwrap());
        let parallel = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap()
            .install(|| build_msf_with_block_size(&streams, 4096).unwrap());
        assert_eq!(serial, parallel);
        let reader = Reader::new(&parallel).unwrap();
        for (i, stream) in streams.iter().enumerate() {
            assert_eq!(reader.stream(i).unwrap().unwrap(), *stream);
        }
        assert!(
            write_msf(&streams, Some(4096), &mut |_, populate| {
                populate(&mut [])
            })
            .is_err()
        );
    }

    #[test]
    fn growing_adds_streams_past_the_last() {
        let streams: Vec<Vec<u8>> = (0..3u8)
            .map(|i| vec![i + 1; 700 * usize::from(i + 1)])
            .collect();
        let file = bald_pdb_msf_write::write::build_msf_with_block_size(&streams, 512).unwrap();
        let reader = super::Reader::new(&file).unwrap();
        let mut updates = std::collections::BTreeMap::new();
        updates.insert(4usize, vec![9; 1500]);
        let (patch, len) = reader.grow_streams(&updates, None).unwrap().unwrap();
        let mut next = file.clone();
        next.resize(len, 0);
        for (at, bytes) in patch.writes {
            next[at..at + bytes.len()].copy_from_slice(&bytes);
        }
        let reader = super::Reader::new(&next).unwrap();
        for (i, stream) in streams.iter().enumerate() {
            assert_eq!(&reader.stream(i).unwrap().unwrap(), stream);
        }
        assert_eq!(reader.stream(3).unwrap().unwrap(), Vec::<u8>::new());
        assert_eq!(reader.stream(4).unwrap().unwrap(), vec![9; 1500]);
        // The repacking path adds them too.
        let all = super::Reader::new(&file)
            .unwrap()
            .replace_streams(updates)
            .unwrap();
        assert_eq!(all.len(), 5);
    }
}
