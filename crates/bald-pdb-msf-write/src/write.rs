//! Write MSF (PDB container) files: page size choice, page allocation
//! with the free-page maps every interval reserves, and parallel page
//! writes balanced across threads.
use anyhow::{Context, Result, bail, ensure};
use bald_error::implementation::integer_context as int_context;
use bald_pdb_model::{push32, put32};
use rayon::prelude::*;

pub const SIGNATURE: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
pub const BLOCK_SIZES: [usize; 7] = [512, 1024, 2048, 4096, 8192, 16384, 32768];

// Match LLVM's supported file-size bounds, including its conservative bounds
// for 16 KiB and 32 KiB pages. Individual streams remain limited to < 4 GiB.
const FORMATS: [(usize, u64); 4] = [
    (4096, u32::MAX as u64),
    (8192, u32::MAX as u64 * 2),
    (16384, u32::MAX as u64 * 3),
    (32768, u32::MAX as u64 * 4),
];

pub fn choose_block_size(sizes: &[usize]) -> Result<usize> {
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
pub fn allocate_blocks(next: &mut u32, count: u32, block_size: usize) -> Result<Vec<u32>> {
    let block_size = block_size as u32;
    if count > 16 && block_size >= 512 {
        return allocate_runs(next, count, block_size);
    }
    let mut blocks = Vec::with_capacity(count as usize);
    if block_size.is_power_of_two() {
        // Supported MSF sizes are powers of two. Tiny page lists need no
        // division either, while arbitrary public-API inputs keep modulo.
        allocate_small(next, count, &mut blocks, |page| page & (block_size - 1))?;
    } else {
        allocate_small(next, count, &mut blocks, |page| page % block_size)?;
    }
    Ok(blocks)
}

#[inline]
fn allocate_small(
    next: &mut u32,
    count: u32,
    blocks: &mut Vec<u32>,
    residue: impl Fn(u32) -> u32,
) -> Result<()> {
    for _ in 0..count {
        let residue = residue(*next);
        if matches!(residue, 1 | 2) {
            *next = next
                .checked_add(3 - residue)
                .context("PDB block count overflow")?;
        }
        blocks.push(*next);
        *next = next.checked_add(1).context("PDB block count overflow")?;
    }
    Ok(())
}

// Extend whole consecutive runs between the two reserved FPM slots. Keep
// small allocations on their existing path, without the run-planning setup.
#[inline(never)]
fn allocate_runs(next: &mut u32, count: u32, block_size: u32) -> Result<Vec<u32>> {
    let mut blocks = Vec::with_capacity(count as usize);
    let mut left = count;
    while left != 0 {
        let mut residue = *next % block_size;
        if matches!(residue, 1 | 2) {
            *next = next
                .checked_add(3 - residue)
                .context("PDB block count overflow")?;
            residue = 3;
        }
        // Slot zero belongs to the preceding run; slots one and two are gaps.
        let available = if residue == 0 {
            1
        } else {
            block_size - residue + 1
        };
        let run = left.min(available).min(u32::MAX - *next);
        // On overflow the old page loop advances next to MAX before failing.
        // Its final unreturnable page need not be appended to this temporary.
        ensure!(run != 0, "PDB block count overflow");
        let end = *next + run;
        blocks.extend(*next..end);
        *next = end;
        left -= run;
    }
    Ok(blocks)
}

pub fn build_msf(streams: &[Vec<u8>]) -> Result<Vec<u8>> {
    let sizes: Vec<usize> = streams.iter().map(Vec::len).collect();
    let block_size = choose_block_size(&sizes)?;
    build_msf_with_block_size(streams, block_size)
}

pub fn build_msf_with_block_size(streams: &[Vec<u8>], block_size: usize) -> Result<Vec<u8>> {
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
    writer: &mut bald_pdb_model::OutputWriter<'_>,
) -> Result<()> {
    let block_size = match block_size {
        Some(size) => size,
        None => choose_block_size(&streams.iter().map(Vec::len).collect::<Vec<_>>())?,
    };
    ensure!(
        BLOCK_SIZES.contains(&block_size),
        "unsupported PDB page size: {block_size}"
    );
    let stream_count =
        u32::try_from(streams.len()).map_err(|e| int_context(e, "PDB stream count exceeds u32"))?;
    let stream_sizes: Vec<u32> = streams
        .iter()
        .map(|stream| {
            let size = u32::try_from(stream.len())
                .map_err(|e| int_context(e, "PDB stream exceeds 4 GiB"))?;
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
        let count = u32::try_from(count)
            .map_err(|e| int_context(e, "PDB stream block count exceeds u32"))?;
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
    let encoded_directory_size = u32::try_from(directory_size)
        .map_err(|e| int_context(e, "PDB stream directory exceeds 4 GiB"))?;
    let directory_count = directory_size.div_ceil(block_size);
    if directory_count > block_size / 4 {
        bail!("PDB stream directory is too large for one block map");
    }
    let directory_count = u32::try_from(directory_count)
        .map_err(|e| int_context(e, "PDB directory block count exceeds u32"))?;
    let directory_blocks = allocate_blocks(&mut next_block, directory_count, block_size)?;
    let block_count =
        usize::try_from(next_block).map_err(|e| int_context(e, "PDB block count exceeds usize"))?;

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
        mark_pages_used(out, block_count, block_size);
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
                let mut first = 0;
                while first < blocks.len() {
                    let mut end = first + 1;
                    while end < blocks.len() && blocks[end] == blocks[end - 1] + 1 {
                        end += 1;
                    }
                    let chunk = &stream[first * block_size..(end * block_size).min(stream.len())];
                    let at = usize::try_from(blocks[first]).expect("PDB block index fits usize")
                        * block_size;
                    out[at..at + chunk.len()].copy_from_slice(chunk);
                    first = end;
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

// Both free-page maps describe every page in a freshly allocated image.
#[inline]
fn mark_pages_used(out: &mut [u8], block_count: usize, block_size: usize) {
    if block_count == 0 {
        return;
    }
    let span = block_size * 8;
    for (interval, first) in (0..block_count).step_by(span).enumerate() {
        let used = (block_count - first).min(span);
        let whole = used / 8;
        let tail = used % 8;
        for slot in [1, 2] {
            let at = (interval * block_size + slot) * block_size;
            if whole != 0 {
                out[at..at + whole].fill(0);
            }
            if tail != 0 {
                // Preserve the unused high bits of the last byte.
                out[at + whole] &= u8::MAX << tail;
            }
        }
    }
}

/// Partition contiguous jobs by payload bytes, rather than job count: module
/// streams vary from a handful of bytes to hundreds of full-size chunks.
pub fn balanced_batches(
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
    use super::*;

    fn scalar_mark(out: &mut [u8], count: usize, size: usize) {
        for page in 0..count {
            for slot in [1, 2] {
                let map = page / (size * 8) * size + slot;
                out[map * size + page % (size * 8) / 8] &= !(1 << (page % 8));
            }
        }
    }

    fn fpm_buffer_size(count: usize, size: usize) -> usize {
        let intervals = count.div_ceil(size * 8).max(1);
        ((intervals - 1) * size + 3) * size
    }

    #[test]
    fn free_maps_match_bitwise_reference_at_every_boundary() {
        for size in BLOCK_SIZES {
            let mut counts = vec![0, 1, 5, 7, 8, 9, size * 8 - 1, size * 8];
            if size <= 4096 {
                counts.extend([size * 8 + 1, size * 16 + 9]);
            }
            for count in counts {
                let mut actual: Vec<_> = (0..fpm_buffer_size(count, size))
                    .map(|i| (i * 73 + i / 11) as u8)
                    .collect();
                let mut expected = actual.clone();
                scalar_mark(&mut expected, count, size);
                mark_pages_used(&mut actual, count, size);
                assert_eq!(actual, expected, "size={size} count={count}");
            }
        }
    }

    #[test]
    #[ignore = "component performance measurement"]
    fn benchmark_free_page_maps() {
        use std::{hint::black_box, time::Instant};
        for (size, count, iterations) in [
            (512, 0, 10000),
            (512, 5, 10000),
            (512, 8, 10000),
            (512, 9, 10000),
            (512, 4096, 100),
            (512, 4097, 100),
            (512, 65536, 20),
            (512, 1048576, 2),
            (4096, 5, 10000),
            (4096, 32768, 50),
            (4096, 32769, 50),
            (4096, 65536, 20),
            (32768, 262144, 5),
        ] {
            let mut output = vec![0xff; fpm_buffer_size(count, size)];
            let mut expected = output.clone();
            scalar_mark(&mut expected, count, size);
            let mut elapsed = 0;
            for _ in 0..iterations {
                // Reset only bitmap pages, without touching intervening gaps.
                for interval in 0..count.div_ceil(size * 8) {
                    for slot in [1, 2] {
                        let at = (interval * size + slot) * size;
                        output[at..at + size].fill(0xff);
                    }
                }
                let start = Instant::now();
                mark_pages_used(black_box(&mut output), black_box(count), black_box(size));
                elapsed += start.elapsed().as_nanos();
            }
            assert_eq!(output, expected);
            let fingerprint = output
                .iter()
                .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
            println!(
                "BENCH {{\"case\":\"{size}-{count}\",\"iterations\":{iterations},\"ns\":{elapsed},\"block_size\":{size},\"blocks\":{count},\"fingerprint\":{fingerprint}}}"
            );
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
