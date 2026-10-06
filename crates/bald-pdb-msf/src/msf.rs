//! MSF page allocation, including large PDBs and reserved free-page maps.
use super::{push32, put32};
use crate::types::u32_at;
use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;

const SIGNATURE: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const BLOCK_SIZES: [usize; 7] = [512, 1024, 2048, 4096, 8192, 16384, 32768];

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

/// Per stream, a byte range its replacement is known to share with the
/// stream as it was: pages wholly inside it are not compared.
pub type Kept = std::collections::BTreeMap<usize, std::ops::Range<usize>>;

fn is_kept(kept: &Kept, stream: usize, page: usize, block_size: usize) -> bool {
    kept.get(&stream).is_some_and(|range| {
        range.start <= page * block_size && (page + 1) * block_size <= range.end
    })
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
        ensure!(
            updates.keys().all(|&i| i < self.streams.len()),
            "missing replacement stream"
        );
        (0..self.streams.len())
            .map(|i| {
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
            for (n, (&page, chunk)) in pages.iter().zip(data.chunks(self.block_size)).enumerate() {
                if is_kept(kept, i, n, self.block_size) {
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
    /// keeps its pages, grows onto new ones appended to the file, and a new
    /// directory and block map follow them. Pages a stream no longer needs
    /// stay allocated. Returns the writes and the file's new length, or
    /// `None` if the page size would change.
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
        let mut next = u32::try_from(old_blocks).context("PDB block count exceeds u32")?;
        let mut streams = self.streams.clone();
        let mut pages: std::collections::BTreeMap<usize, Vec<u8>> =
            std::collections::BTreeMap::new();
        for (&i, data) in updates {
            let (size, list) = streams
                .get_mut(i)
                .and_then(Option::as_mut)
                .context("missing replacement stream")?;
            let count = data.len().div_ceil(bs);
            if count > list.len() {
                let extra = u32::try_from(count - list.len()).context("PDB stream too large")?;
                list.extend(allocate_blocks(&mut next, extra, bs)?);
            }
            list.truncate(count);
            *size = data.len();
            for (n, (&page, chunk)) in list.iter().zip(data.chunks(bs)).enumerate() {
                if is_kept(kept, i, n, bs) {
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
            for &page in list {
                push32(&mut directory, page);
            }
        }
        let directory_count = directory.len().div_ceil(bs);
        ensure!(
            directory_count <= bs / 4,
            "PDB stream directory is too large for one block map"
        );
        let directory_blocks = allocate_blocks(&mut next, directory_count as u32, bs)?;
        let map = allocate_blocks(&mut next, 1, bs)?[0];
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
        // Free-page maps: every interval's two reserved pages exist, and each
        // new block (reserved pages included) is marked used.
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
        for block in old_blocks..blocks {
            let bit = block % (bs * 8);
            for slot in [1, 2] {
                let map_block = block / (bs * 8) * bs + slot;
                fpm(map_block, &mut pages);
                pages.get_mut(&map_block).unwrap()[bit / 8] &= !(1 << (bit % 8));
            }
        }
        let mut header = self.bytes[..bs].to_vec();
        put32(&mut header, 40, next);
        put32(&mut header, 44, u32::try_from(directory.len())?);
        put32(&mut header, 52, map);
        pages.insert(0, header);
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
            let mut out = vec![0; *size];
            out.par_chunks_mut(self.block_size)
                .zip(pages.par_iter())
                .for_each(|(chunk, &page)| {
                    let at = page as usize * self.block_size;
                    chunk.copy_from_slice(&self.bytes[at..at + chunk.len()]);
                });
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

// Match LLVM's supported file-size bounds, including its conservative bounds
// for 16 KiB and 32 KiB pages. Individual streams remain limited to < 4 GiB.
const FORMATS: [(usize, u64); 4] = [
    (4096, u32::MAX as u64),
    (8192, u32::MAX as u64 * 2),
    (16384, u32::MAX as u64 * 3),
    (32768, u32::MAX as u64 * 4),
];

fn choose_block_size(sizes: &[usize]) -> Result<usize> {
    ensure!(
        sizes.len() <= u32::MAX as usize,
        "PDB stream count exceeds u32"
    );
    ensure!(
        sizes.iter().all(|&size| size < u32::MAX as usize),
        "PDB stream exceeds the maximum present-stream size"
    );
    for (block_size, maximum) in FORMATS {
        let data_blocks = sizes.iter().try_fold(0u64, |sum, &size| {
            sum.checked_add(size.div_ceil(block_size) as u64)
                .context("PDB block count overflow")
        })?;
        let directory_size = 4 + sizes.len() as u64 * 4 + data_blocks * 4;
        let directory_blocks = directory_size.div_ceil(block_size as u64);
        if directory_blocks > block_size as u64 / 4 {
            continue;
        }
        // Every interval reserves slots 1 and 2. Start after the superblock,
        // first FPM pair and directory map; reserve additional pairs as needed.
        let payload = data_blocks + directory_blocks;
        let usable = block_size as u64 - 2;
        let extra_fpm_pairs = payload / usable;
        let total_blocks = 4 + payload + 2 * extra_fpm_pairs;
        if total_blocks * block_size as u64 <= maximum {
            return Ok(block_size);
        }
    }
    bail!("PDB exceeds supported MSF page-size or directory limits")
}

/// MSF reserves two free-page-map slots in every block-size interval,
/// including intervals whose FPM data is not needed yet.
fn allocate_blocks(next: &mut u32, count: u32, block_size: usize) -> Result<Vec<u32>> {
    let mut blocks = Vec::with_capacity(count as usize);
    for _ in 0..count {
        if matches!(*next % block_size as u32, 1 | 2) {
            *next = next
                .checked_add(3 - *next % block_size as u32)
                .context("PDB block count overflow")?;
        }
        blocks.push(*next);
        *next = next.checked_add(1).context("PDB block count overflow")?;
    }
    Ok(blocks)
}

pub fn build_msf(streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    let sizes: Vec<usize> = streams.iter().map(Vec::len).collect();
    let block_size = choose_block_size(&sizes)?;
    build_msf_with_block_size(streams, block_size)
}

fn build_msf_with_block_size(streams: &[Vec<u8>], block_size: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    write_msf(streams, Some(block_size), &mut |size, populate| {
        output.resize(size, 0);
        populate(&mut output)
    })?;
    Ok(output)
}

pub fn write_msf(
    streams: &[Vec<u8>],
    block_size: Option<usize>,
    writer: &mut super::OutputWriter<'_>,
) -> Result<()> {
    let block_size = match block_size {
        Some(size) => size,
        None => choose_block_size(&streams.iter().map(Vec::len).collect::<Vec<_>>())?,
    };
    ensure!(
        BLOCK_SIZES.contains(&block_size),
        "unsupported PDB page size: {block_size}"
    );
    let stream_count = u32::try_from(streams.len()).context("PDB stream count exceeds u32")?;
    let stream_sizes: Vec<u32> = streams
        .iter()
        .map(|stream| {
            let size = u32::try_from(stream.len()).context("PDB stream exceeds 4 GiB")?;
            ensure!(
                size != u32::MAX,
                "PDB stream size uses the absent-stream sentinel"
            );
            Ok(size)
        })
        .collect::<Result<_>>()?;
    let mut next_block = 4u32; // superblock, two FPM blocks, directory map
    let mut stream_blocks = Vec::with_capacity(streams.len());
    for stream in streams {
        let count = stream.len().div_ceil(block_size);
        let count = u32::try_from(count).context("PDB stream block count exceeds u32")?;
        stream_blocks.push(allocate_blocks(&mut next_block, count, block_size)?);
    }

    let stream_size_bytes = streams
        .len()
        .checked_mul(4)
        .context("PDB stream-size directory overflows usize")?;
    let block_entries = stream_blocks.iter().try_fold(0usize, |count, blocks| {
        count
            .checked_add(blocks.len())
            .context("PDB block directory overflows usize")
    })?;
    let block_bytes = block_entries
        .checked_mul(4)
        .context("PDB block directory overflows usize")?;
    let directory_size = 4usize
        .checked_add(stream_size_bytes)
        .and_then(|size| size.checked_add(block_bytes))
        .context("PDB stream directory overflows usize")?;
    let encoded_directory_size =
        u32::try_from(directory_size).context("PDB stream directory exceeds 4 GiB")?;
    let directory_count = directory_size.div_ceil(block_size);
    if directory_count > block_size / 4 {
        bail!("PDB stream directory is too large for one block map");
    }
    let directory_count =
        u32::try_from(directory_count).context("PDB directory block count exceeds u32")?;
    let directory_blocks = allocate_blocks(&mut next_block, directory_count, block_size)?;
    let block_count = usize::try_from(next_block).context("PDB block count exceeds usize")?;

    let output_size = block_count
        .checked_mul(block_size)
        .context("PDB output size overflows usize")?;
    let maximum = FORMATS
        .iter()
        .find(|&&(size, _)| size == block_size)
        .map_or(u32::MAX as u64, |&(_, maximum)| maximum);
    ensure!(
        output_size as u64 <= maximum,
        "PDB exceeds the requested page size's maximum file size"
    );
    writer(output_size, &mut |out: &mut [u8]| {
        ensure!(
            out.len() == output_size,
            "PDB writer returned an incorrectly sized buffer"
        );
        out[..32].copy_from_slice(SIGNATURE);
        put32(
            out,
            32,
            u32::try_from(block_size).expect("PDB block size fits u32"),
        );
        put32(out, 36, 2); // active free-block map
        put32(out, 40, next_block);
        put32(out, 44, encoded_directory_size);
        put32(out, 52, 3); // directory block-map block

        for interval in (0..block_count).step_by(block_size) {
            for slot in [1, 2] {
                let block = interval + slot;
                if block < block_count {
                    out[block * block_size..(block + 1) * block_size].fill(0xff);
                }
            }
        }
        for block in 0..block_count {
            let map_interval = block / (block_size * 8);
            let bit = block % (block_size * 8);
            for slot in [1, 2] {
                let map_block = map_interval * block_size + slot;
                out[map_block * block_size + bit / 8] &= !(1 << (bit % 8));
            }
        }
        for (i, &block) in directory_blocks.iter().enumerate() {
            put32(out, 3 * block_size + i * 4, block);
        }
        if output_size >= 4 * 1024 * 1024 && rayon::current_num_threads() > 1 {
            // Split large streams too, so one big symbol/type stream does not
            // leave one worker copying most of the PDB. Allocation above gives
            // every stream block a unique in-range page and excludes all FPM,
            // header and directory pages; these parallel writes cannot overlap.
            let jobs: Vec<_> = streams
                .iter()
                .zip(&stream_blocks)
                .flat_map(|(stream, blocks)| {
                    stream.chunks(block_size * 128).zip(blocks.chunks(128))
                })
                .collect();
            let shared = bald_parallel_write::SharedMut::new(out);
            // Bound mapped-page fault concurrency on Windows. More writers
            // can spend substantially more CPU time contending in the kernel.
            // Other platforms retain one independently scheduled job per chunk.
            let batches = if cfg!(windows) {
                balanced_batches(jobs.iter().map(|(stream, _)| stream.len()), 4)
            } else {
                (0..jobs.len()).map(|i| i..i + 1).collect()
            };
            batches.par_iter().for_each(|batch| {
                for (stream, blocks) in &jobs[batch.clone()] {
                    let mut first = 0;
                    while first < blocks.len() {
                        let mut end = first + 1;
                        while end < blocks.len() && blocks[end] == blocks[end - 1] + 1 {
                            end += 1;
                        }
                        let chunk =
                            &stream[first * block_size..(end * block_size).min(stream.len())];
                        let at = blocks[first] as usize * block_size;
                        // SAFETY: the checked, unique block allocation above
                        // assigns this job exclusive ownership of this contiguous
                        // run. Stop at reserved FPM gaps instead of copying them.
                        unsafe { shared.range(at..at + chunk.len()) }.copy_from_slice(chunk);
                        first = end;
                    }
                }
            });
        } else {
            for (stream, blocks) in streams.iter().zip(&stream_blocks) {
                for (chunk, &block) in stream.chunks(block_size).zip(blocks) {
                    let at =
                        usize::try_from(block).expect("PDB block index fits usize") * block_size;
                    out[at..at + chunk.len()].copy_from_slice(chunk);
                }
            }
        }

        let mut directory = Vec::with_capacity(directory_size);
        push32(&mut directory, stream_count);
        for &stream_size in &stream_sizes {
            push32(&mut directory, stream_size);
        }
        for blocks in &stream_blocks {
            for &block in blocks {
                push32(&mut directory, block);
            }
        }
        for (chunk, &block) in directory.chunks(block_size).zip(&directory_blocks) {
            let at =
                usize::try_from(block).expect("PDB directory block index fits usize") * block_size;
            out[at..at + chunk.len()].copy_from_slice(chunk);
        }
        Ok(())
    })
}

/// Partition contiguous jobs by payload bytes, rather than job count: module
/// streams vary from a handful of bytes to hundreds of full-size chunks.
fn balanced_batches(
    sizes: impl Iterator<Item = usize> + Clone,
    count: usize,
) -> Vec<std::ops::Range<usize>> {
    let total: usize = sizes.clone().sum();
    let mut batches = Vec::with_capacity(count);
    let mut bytes = 0;
    let mut start = 0;
    let mut end = 0;
    for size in sizes {
        bytes += size;
        end += 1;
        if batches.len() + 1 < count && bytes >= total / count * (batches.len() + 1) {
            batches.push(start..end);
            start = end;
        }
    }
    if start < end {
        batches.push(start..end);
    }
    batches
}

#[cfg(test)]
mod tests {
    #[test]
    fn grown_streams_read_back_and_keep_the_others() {
        let streams: Vec<Vec<u8>> = (0..6u8)
            .map(|i| vec![i; 3000 + usize::from(i) * 700])
            .collect();
        let mut file = super::build_msf_with_block_size(&streams, 512).unwrap();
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

    use super::*;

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
    fn writer_batches_balance_skewed_stream_sizes() {
        let sizes = [vec![1; 100], vec![100; 100], vec![7; 500]].concat();
        let batches = balanced_batches(sizes.iter().copied(), 4);
        assert_eq!(batches.len(), 4);
        assert_eq!(batches.first().unwrap().start, 0);
        assert_eq!(batches.last().unwrap().end, sizes.len());
        let target = sizes.iter().sum::<usize>() / 4;
        for (i, batch) in batches.iter().enumerate() {
            let size: usize = sizes[batch.clone()].iter().sum();
            assert!(size.abs_diff(target) <= 100);
            if i > 0 {
                assert_eq!(batches[i - 1].end, batch.start);
            }
        }
        assert!(balanced_batches(std::iter::empty(), 4).is_empty());
        assert_eq!(balanced_batches([2].into_iter(), 4), vec![0..1]);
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
    fn chooses_large_pages_without_allocating_gigabytes() {
        let gib = 1024 * 1024 * 1024;
        assert_eq!(choose_block_size(&[gib; 3]).unwrap(), 4096);
        // Chrome.dll's reference PDB exceeds 6 GiB; all individual streams
        // still fit in the 32-bit stream-size field.
        assert_eq!(choose_block_size(&[gib; 7]).unwrap(), 8192);
        assert_eq!(choose_block_size(&[gib; 8]).unwrap(), 16384);
        assert_eq!(choose_block_size(&[gib; 12]).unwrap(), 32768);
        assert!(choose_block_size(&[gib; 16]).is_err());
        assert!(choose_block_size(&[u32::MAX as usize]).is_err());
    }

    #[test]
    fn planned_page_count_matches_reserved_slot_allocation() {
        for block_size in [4096, 8192, 16384, 32768] {
            for count in [
                0,
                1,
                block_size - 4,
                block_size - 3,
                block_size - 2,
                block_size * 2 - 5,
                block_size * 2 - 4,
            ] {
                let mut next = 4;
                allocate_blocks(&mut next, count as u32, block_size).unwrap();
                assert_eq!(next as usize, 4 + count + 2 * (count / (block_size - 2)));
            }
        }
    }

    #[test]
    fn large_page_directory_and_payload_cross_reserved_fpm_slots() {
        let block_size = 8192;
        let mut stream = vec![0xa5; 65 * 1024 * 1024 + 17];
        for (i, page) in stream.chunks_mut(block_size).enumerate() {
            page[..4].copy_from_slice(&(i as u32).to_le_bytes());
        }
        let pdb = build_msf_with_block_size(&[stream.clone(), vec![]], block_size).unwrap();
        let read = |at| u32::from_le_bytes(pdb[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!(read(32), block_size);
        assert_eq!(read(40) * block_size, pdb.len());
        let mut directory = Vec::new();
        for i in 0..read(44).div_ceil(block_size) {
            let page = read(read(52) * block_size + i * 4);
            assert!(!matches!(page % block_size, 1 | 2));
            directory.extend_from_slice(&pdb[page * block_size..(page + 1) * block_size]);
        }
        let dir = |at| u32::from_le_bytes(directory[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!((dir(0), dir(4), dir(8)), (2, stream.len(), 0));
        for (i, expected) in stream.chunks(block_size).enumerate() {
            let page = dir(12 + i * 4);
            assert!(!matches!(page % block_size, 1 | 2));
            assert_eq!(
                &pdb[page * block_size..page * block_size + expected.len()],
                expected
            );
        }
        for slot in [1, 2] {
            for bit in 0..read(40).next_multiple_of(block_size * 8) {
                let page = slot + (bit / (block_size * 8)) * block_size;
                let value =
                    pdb[page * block_size + (bit % (block_size * 8)) / 8] & (1 << (bit % 8));
                assert_eq!(value == 0, bit < read(40));
            }
        }
    }
}
