//! The distinct entries of one class, found in parallel. Inputs are cut
//! into segments at entry boundaries, each segment's entries are hashed on
//! its own thread, and hash shards deduplicate independently. Entries keep
//! ld's insertion order: the order their first copies occur in.

use hashbrown::HashTable;
use rayon::prelude::{
    IndexedParallelIterator, IntoParallelIterator, IntoParallelRefMutIterator, ParallelIterator,
};
use std::hash::Hasher as _;

/// Bytes per segment: big enough that a segment's bookkeeping is noise.
const SEGMENT: usize = 1 << 20;
const SHARD_BITS: u32 = 6;
const SHARDS: usize = 1 << SHARD_BITS;

/// One distinct entry: its first copy, and the largest alignment any copy
/// had.
pub struct Distinct<'link> {
    pub bytes: &'link [u8],
    pub align: u64,
    /// Its first copy, as a position in the sequence of all copies.
    pub first: usize,
}

/// A run of one input's entries: their (offset, length) and entry numbers.
pub struct Segment<'link> {
    pub input: usize,
    /// The position of its first copy in the sequence of all copies.
    pub base: usize,
    data: &'link [u8],
    start: usize,
    end: usize,
    pub copies: Vec<(u32, u32)>,
    hashes: Vec<u64>,
    pub entries: Vec<u32>,
}

/// The distinct entries in insertion order, and the segments in input
/// order.
pub struct Found<'link> {
    pub entries: Vec<Distinct<'link>>,
    pub segments: Vec<Segment<'link>>,
}

pub fn find<'link>(
    inputs: &[&'link [u8]],
    entsize: u64,
    align: u64,
    strings: bool,
) -> Found<'link> {
    let mut segments = Vec::new();
    for (input, &data) in inputs.iter().enumerate() {
        let mut start = 0;
        while start < data.len() {
            let end = next_boundary(data, start + SEGMENT, entsize, strings);
            segments.push(Segment {
                input,
                base: 0,
                data,
                start,
                end,
                copies: Vec::new(),
                hashes: Vec::new(),
                entries: Vec::new(),
            });
            start = end;
        }
    }
    let by_shard: Vec<Vec<Vec<u32>>> = segments
        .par_iter_mut()
        .map(|s| hash_segment(s, entsize, strings))
        .collect();
    let mut total = 0;
    for segment in &mut segments {
        segment.base = total;
        total += segment.copies.len();
    }
    // Each shard sees its own copies in sequence order and keeps the first
    // copy of each distinct entry; per segment, it numbers the copies in
    // its list.
    let (segments_ref, by_shard_ref) = (&segments, &by_shard);
    let shards: Vec<(Vec<Distinct<'link>>, Vec<Vec<u32>>)> = (0..SHARDS)
        .into_par_iter()
        .map(|shard| {
            let mut table: HashTable<(u64, u32)> = HashTable::new();
            let mut distinct: Vec<Distinct<'link>> = Vec::new();
            let mut numbered = Vec::with_capacity(segments_ref.len());
            for (segment, lists) in segments_ref.iter().zip(by_shard_ref) {
                let mut locals = Vec::with_capacity(lists[shard].len());
                for &i in &lists[shard] {
                    let i = i as usize;
                    let (at, len) = segment.copies[i];
                    let hash = segment.hashes[i];
                    let bytes = &segment.data[at as usize..(at + len) as usize];
                    // An entry is aligned as its offset in the input was,
                    // up to the input's alignment.
                    let low = u64::from(at) & u64::from(at).wrapping_neg();
                    let elt = if low == 0 || low > align { align } else { low };
                    let local = match table.find(hash, |&(h, id)| {
                        h == hash && distinct[id as usize].bytes == bytes
                    }) {
                        Some(&(_, id)) => {
                            let entry = &mut distinct[id as usize];
                            entry.align = entry.align.max(elt);
                            id
                        }
                        None => {
                            let id = distinct.len() as u32;
                            distinct.push(Distinct {
                                bytes,
                                align: elt,
                                first: segment.base + i,
                            });
                            table.insert_unique(hash, (hash, id), |&(h, _)| h);
                            id
                        }
                    };
                    locals.push(local);
                }
                numbered.push(locals);
            }
            (distinct, numbered)
        })
        .collect();
    // Number the entries in insertion order.
    let mut order: Vec<(usize, u32, u32)> = shards
        .iter()
        .enumerate()
        .flat_map(|(shard, (distinct, _))| {
            distinct
                .iter()
                .enumerate()
                .map(move |(local, d)| (d.first, shard as u32, local as u32))
        })
        .collect();
    order.sort_unstable();
    let mut renumber: Vec<Vec<u32>> = shards.iter().map(|(d, _)| vec![0; d.len()]).collect();
    for (global, &(_, shard, local)) in order.iter().enumerate() {
        renumber[shard as usize][local as usize] = global as u32;
    }
    let (renumber_ref, shards_ref) = (&renumber, &shards);
    segments
        .par_iter_mut()
        .zip(by_shard)
        .enumerate()
        .for_each(|(index, (segment, lists))| {
            let mut entries = vec![0u32; segment.copies.len()];
            for (shard, list) in lists.iter().enumerate() {
                let locals = &shards_ref[shard].1[index];
                for (&i, &local) in list.iter().zip(locals) {
                    entries[i as usize] = renumber_ref[shard][local as usize];
                }
            }
            segment.entries = entries;
            segment.hashes = Vec::new();
        });
    let mut slots: Vec<Option<Distinct<'link>>> = Vec::new();
    slots.resize_with(order.len(), || None);
    for (shard, (distinct, _)) in shards.into_iter().enumerate() {
        for (local, d) in distinct.into_iter().enumerate() {
            slots[renumber[shard][local] as usize] = Some(d);
        }
    }
    let entries = slots.into_iter().flatten().collect();
    Found { entries, segments }
}

/// The first entry boundary at or after `at`.
fn next_boundary(data: &[u8], at: usize, entsize: u64, strings: bool) -> usize {
    if at >= data.len() {
        return data.len();
    }
    if strings {
        let unit = entsize as usize;
        string_end(data, (at - 1) / unit * unit, unit)
    } else {
        let entsize = entsize as usize;
        at.div_ceil(entsize) * entsize
    }
}

/// Find and hash a segment's copies; returns their indices by shard.
fn hash_segment(segment: &mut Segment<'_>, entsize: u64, strings: bool) -> Vec<Vec<u32>> {
    let data = segment.data;
    let width = if strings { 16 } else { entsize as usize };
    let guess = (segment.end - segment.start) / width;
    let mut copies = Vec::with_capacity(guess);
    let mut hashes = Vec::with_capacity(guess);
    let mut by_shard: Vec<Vec<u32>> = (0..SHARDS)
        .map(|_| Vec::with_capacity(guess / SHARDS))
        .collect();
    let mut at = segment.start;
    while at < segment.end {
        let len = if strings {
            string_end(data, at, entsize as usize) - at
        } else {
            entsize as usize
        };
        let mut hasher = rustc_hash::FxHasher::default();
        hasher.write(&data[at..at + len]);
        // FxHash's high bits pick the shard; mix them with the low ones.
        let hash = hasher.finish().wrapping_mul(0x9E37_79B9_7F4A_7C15);
        by_shard[(hash >> (64 - SHARD_BITS)) as usize].push(copies.len() as u32);
        copies.push((at as u32, len as u32));
        hashes.push(hash);
        at += len;
    }
    segment.copies = copies;
    segment.hashes = hashes;
    by_shard
}

/// A NUL is one whole character; ordinary byte strings keep memchr's path.
#[inline]
fn string_end(data: &[u8], at: usize, unit: usize) -> usize {
    if unit == 1 {
        return memchr::memchr(0, &data[at..]).map_or(data.len(), |n| at + n + 1);
    }
    data[at..]
        .chunks_exact(unit)
        .position(|c| c.iter().all(|&b| b == 0))
        .map_or(data.len(), |n| at + (n + 1) * unit)
}
