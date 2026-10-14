use std::sync::Mutex;

use bald_output_digest::{DIGEST_CHUNK, DigestPartial, digest_chunk_partial};

/// Which build-ID chunks a writer may digest as soon as its own bytes land.
/// A chunk qualifies only when one writer owns all of it: a byte some other
/// writer stores later (a nested section, merged strings between copy jobs,
/// script data) would otherwise be hashed before it is final.
pub struct EarlyChunks(Vec<u8>);

const COPY: u8 = 1;
const MERGE: u8 = 2;

/// File ranges of the writers that share the content region.
pub struct ChunkWriters<'a> {
    /// Every output section with file bytes.
    pub sections: Ranges<'a>,
    /// Every retained merge group.
    pub groups: Ranges<'a>,
    /// Each output section's copy jobs, first start to last end.
    pub copies: Ranges<'a>,
    /// Anything else that writes inside a section: script data, merged
    /// strings found at write time, the linker's own contents beside inputs.
    pub others: Ranges<'a>,
}

pub type Ranges<'a> = &'a mut dyn Iterator<Item = (u64, u64)>;

impl EarlyChunks {
    pub fn plan(boundary_chunk: usize, writers: ChunkWriters<'_>) -> Self {
        let count = |ranges: Ranges<'_>| {
            let mut delta = vec![0i32; boundary_chunk + 1];
            for (start, end) in ranges.filter(|&(start, end)| start < end) {
                let first = (start / DIGEST_CHUNK as u64) as usize;
                let last = ((end - 1) / DIGEST_CHUNK as u64) as usize;
                if first < boundary_chunk {
                    delta[first] += 1;
                    delta[(last + 1).min(boundary_chunk)] -= 1;
                }
            }
            let mut running = 0;
            delta.truncate(boundary_chunk);
            for value in &mut delta {
                running += *value;
                *value = running;
            }
            delta
        };
        let sections = count(writers.sections);
        let groups = count(writers.groups);
        let copies = count(writers.copies);
        let others = count(writers.others);
        let kinds = (0..boundary_chunk)
            .map(
                |chunk| match (sections[chunk], groups[chunk], copies[chunk], others[chunk]) {
                    (1, 0, _, 0) => COPY,
                    (1, 1, 0, 0) => MERGE,
                    _ => 0,
                },
            )
            .collect();
        Self(kinds)
    }

    fn allows(&self, chunk: usize, merge: bool) -> bool {
        self.0.get(chunk) == Some(if merge { &MERGE } else { &COPY })
    }
}

/// Digests the chunks in `first_chunk..end_chunk` that `chunks` lets a copy
/// (or, with `merge`, a merge) writer hash, and drops their pages.
pub fn hash_and_discard_chunks(
    out_base: usize,
    (first_chunk, end_chunk): (usize, usize),
    (chunks, merge): (&EarlyChunks, bool),
    partials: &[Mutex<Option<DigestPartial>>],
) {
    let mut run = None;
    for chunk in first_chunk..=end_chunk {
        let partial = partials
            .get(chunk)
            .filter(|_| chunk < end_chunk && chunks.allows(chunk, merge));
        if let Some(partial) = partial {
            let byte_start = chunk * DIGEST_CHUNK;
            let bytes = unsafe {
                std::slice::from_raw_parts((out_base + byte_start) as *const u8, DIGEST_CHUNK)
            };
            *partial
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some(digest_chunk_partial(chunk, bytes));
            run.get_or_insert(chunk);
        } else if let Some(start) = run.take() {
            let len = (chunk - start) * DIGEST_CHUNK;
            discard(start * DIGEST_CHUNK, len, out_base);
        }
    }
}

pub fn hash_missing_chunks(
    out_base: usize,
    first_chunk: usize,
    end_chunk: usize,
    chunks: &EarlyChunks,
    partials: &[Mutex<Option<DigestPartial>>],
) {
    for (chunk, partial_lock) in partials
        .iter()
        .enumerate()
        .take(end_chunk)
        .skip(first_chunk)
        .filter(|&(chunk, _)| chunks.allows(chunk, false))
    {
        let mut partial = partial_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if partial.is_some() {
            continue;
        }
        let byte_start = chunk * DIGEST_CHUNK;
        let bytes = unsafe {
            std::slice::from_raw_parts((out_base + byte_start) as *const u8, DIGEST_CHUNK)
        };
        *partial = Some(digest_chunk_partial(chunk, bytes));
        discard(byte_start, DIGEST_CHUNK, out_base);
    }
}

#[cfg(target_os = "linux")]
fn discard(byte_start: usize, len: usize, out_base: usize) {
    unsafe {
        libc::madvise(
            (out_base + byte_start) as *mut libc::c_void,
            len,
            libc::MADV_DONTNEED,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn discard(_byte_start: usize, _len: usize, _out_base: usize) {}
