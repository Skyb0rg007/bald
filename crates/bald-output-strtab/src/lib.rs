//! A large `.strtab` assembled one digest chunk at a time.
//!
//! Symbol units copied each name straight into the output mapping: every
//! store missed the cache, read its line for ownership, and the digest then
//! read all of it back. Here each 1 MiB digest chunk of the table gathers
//! its names into a cache-resident staging buffer, is hashed there, and is
//! copied out with non-temporal stores. The units write only the entries.
use bald_elf_abi::Sym;
use bald_output_digest::{DIGEST_CHUNK, DigestPartial, digest_chunk_partial};
use rayon::prelude::*;

/// A symbol unit's names: where they start in `.strtab`, and the entries.
pub type NameUnit<'a, 'link> = (usize, &'a [(Sym, &'link [u8])]);

thread_local! {
    static STAGING: std::cell::RefCell<Vec<u128>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Write `.strtab` (the `strings` bytes at file offset `offset`) from
/// `units`. Returns the digest chunks wholly inside it, and their partials
/// when `hash`; the rest of the table is written with ordinary stores.
pub fn write(
    units: &[NameUnit<'_, '_>],
    strings: &mut [u8],
    offset: usize,
    hash: bool,
) -> (std::ops::Range<usize>, Vec<DigestPartial>) {
    let end = offset + strings.len();
    let chunks = offset.div_ceil(DIGEST_CHUNK)..end / DIGEST_CHUNK;
    let base = strings.as_mut_ptr() as usize;
    // Pieces of the table, as (start, end) table offsets: the partial chunk
    // at each end, then every whole chunk.
    let head = (chunks.start * DIGEST_CHUNK).min(end) - offset;
    let tail = (chunks.end * DIGEST_CHUNK).max(offset + head) - offset;
    for (lo, hi) in [(0, head), (tail, strings.len())] {
        if lo < hi {
            // SAFETY: a range of `strings`, which this function owns.
            gather(units, lo, unsafe { std::slice::from_raw_parts_mut((base + lo) as *mut u8, hi - lo) });
        }
    }
    let partials = chunks
        .clone()
        .into_par_iter()
        .map(|chunk| {
            let lo = chunk * DIGEST_CHUNK - offset;
            STAGING.with(|cell| {
                let mut staging = cell.borrow_mut();
                staging.resize(DIGEST_CHUNK / 16, 0);
                let bytes: &mut [u8] = bytemuck::cast_slice_mut(staging.as_mut_slice());
                gather(units, lo, bytes);
                let partial = hash.then(|| digest_chunk_partial(chunk, bytes));
                // SAFETY: a whole chunk of `strings`, disjoint from every other
                // task's, at a 1 MiB file offset of a page-aligned mapping.
                unsafe { stream((base + lo) as *mut u8, bytes) };
                partial
            })
        })
        .collect::<Vec<_>>();
    (chunks, partials.into_iter().flatten().collect())
}

/// Fill `out` with the table bytes from table offset `lo`: each entry's
/// name and NUL, the leading NUL at offset zero.
fn gather(units: &[NameUnit<'_, '_>], lo: usize, out: &mut [u8]) {
    let hi = lo + out.len();
    let mut at = 0;
    if lo == 0 && !out.is_empty() {
        out[0] = 0;
        at = 1;
    }
    // The last unit starting at or before the first byte wanted.
    let first = units.partition_point(|&(start, _)| start <= lo + at).saturating_sub(1);
    for &(start, entries) in &units[first..] {
        if start >= hi {
            break;
        }
        let mut position = start;
        for (index, &(_, name)) in entries.iter().enumerate() {
            let next = position + name.len() + 1;
            if next > lo + at {
                if let Some((_, ahead)) = entries.get(index + 16) {
                    bald_parallel_write::prefetch_read(*ahead);
                }
                // The overlap of this entry's bytes with what is still wanted.
                let from = (lo + at).max(position);
                let to = next.min(hi);
                let name_to = to.min(position + name.len());
                if from < name_to {
                    out[from - lo..name_to - lo].copy_from_slice(&name[from - position..name_to - position]);
                }
                if to == next {
                    out[next - 1 - lo] = 0;
                }
                at = to - lo;
                if at == out.len() {
                    return;
                }
            }
            position = next;
        }
    }
}

/// Copy `bytes` to `to` with non-temporal stores.
///
/// # Safety
/// `to` must be valid for `bytes.len()` writes.
unsafe fn stream(to: *mut u8, bytes: &[u8]) {
    if !(to as usize).is_multiple_of(16) {
        // SAFETY: the caller's contract.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len()) };
        return;
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: SSE2 is baseline on x86-64; aligned, in-bounds stores.
    unsafe {
        use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_sfence, _mm_stream_si128};
        let words = bytes.len() / 16;
        for i in 0..words {
            let value = _mm_loadu_si128(bytes.as_ptr().add(i * 16).cast::<__m128i>());
            _mm_stream_si128(to.add(i * 16).cast::<__m128i>(), value);
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr().add(words * 16), to.add(words * 16), bytes.len() % 16);
        _mm_sfence();
    }
    #[cfg(not(target_arch = "x86_64"))]
    // SAFETY: the caller's contract.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len());
    }
}

/// A string table at least this large is hashed and discarded by one
/// background thread once written: its dirty pages then leave the mapping
/// without the workers contending on the file's page-cache lock.
pub const MIN: u64 = 64 << 20;

/// Start that pass over the digest chunks wholly inside `.strtab`, hashing
/// each when `hash` and then dropping its translations; the bytes stay in
/// the page cache. Returns the chunk range and the thread.
#[allow(clippy::type_complexity)]
pub fn in_background(
    tail: &mut [u8],
    tail_off: usize,
    (offset, size): (u64, u64),
    hash: bool,
) -> Option<(std::ops::Range<usize>, std::thread::JoinHandle<Vec<DigestPartial>>)> {
    if !cfg!(target_os = "linux") || size < MIN || bald_execution::embedded() {
        return None;
    }
    let (start, end) = (usize::try_from(offset).ok()?, usize::try_from(offset + size).ok()?);
    let chunks = start.div_ceil(DIGEST_CHUNK)..end / DIGEST_CHUNK;
    if chunks.is_empty() || chunks.start * DIGEST_CHUNK < tail_off || chunks.end * DIGEST_CHUNK - tail_off > tail.len()
    {
        return None;
    }
    let base = tail.as_mut_ptr() as usize - tail_off;
    let range = chunks.clone();
    let handle = std::thread::spawn(move || {
        let mut partials = Vec::with_capacity(if hash { chunks.len() } else { 0 });
        for chunk in chunks {
            let at = (base + chunk * DIGEST_CHUNK) as *mut u8;
            // SAFETY: a chunk of the caller's mapping inside `.strtab`, which
            // every writer has finished; the caller joins this thread before
            // the mapping goes away, and nothing else touches these bytes.
            let bytes = unsafe { std::slice::from_raw_parts(at, DIGEST_CHUNK) };
            if hash {
                partials.push(digest_chunk_partial(chunk, bytes));
            }
            #[cfg(target_os = "linux")]
            // SAFETY: page-aligned (1 MiB chunks of a page-aligned file
            // mapping); MADV_DONTNEED keeps a shared file mapping's bytes.
            unsafe {
                libc::madvise(at.cast(), DIGEST_CHUNK, libc::MADV_DONTNEED);
            }
        }
        partials
    });
    Some((range, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytemuck::Zeroable;

    #[test]
    fn staged_table_matches_the_plain_concatenation_and_its_digest() {
        // Names of varied lengths, in units of varied sizes, spanning several
        // digest chunks from an unaligned file offset.
        let names: Vec<Vec<u8>> =
            (0..90_000u32).map(|i| format!("_ZN{}name{}E", "x".repeat((i % 61) as usize), i).into_bytes()).collect();
        let entries: Vec<(Sym, &[u8])> = names.iter().map(|name| (Sym::zeroed(), name.as_slice())).collect();
        let mut expected = vec![0u8];
        let mut units = Vec::new();
        let mut at = 0;
        for size in [1usize, 7, 4096, 333, 50_000].iter().cycle() {
            if at == entries.len() {
                break;
            }
            let end = (at + size).min(entries.len());
            units.push((expected.len(), &entries[at..end]));
            for (_, name) in &entries[at..end] {
                expected.extend_from_slice(name);
                expected.push(0);
            }
            at = end;
        }
        let offset = 3 * 4096 + 17;
        // Laid out as in a mapping: file offset zero is 16-byte aligned.
        let mut image = vec![0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaau128; (offset + expected.len()).div_ceil(16)];
        let image: &mut [u8] = bytemuck::cast_slice_mut(image.as_mut_slice());
        let strings = &mut image[offset..offset + expected.len()];
        let (chunks, partials) = write(&units, strings, offset, true);
        assert!(*strings == *expected);
        assert!(chunks.len() >= 2);
        let mut file = vec![0u8; offset];
        file.extend_from_slice(&expected);
        for (chunk, partial) in chunks.zip(partials) {
            let bytes = &file[chunk * DIGEST_CHUNK..(chunk + 1) * DIGEST_CHUNK];
            assert!(partial == digest_chunk_partial(chunk, bytes));
        }
    }
}
