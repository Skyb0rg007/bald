//! Per-chunk completion counts for the build-ID digest of an ordered copy.
//!
//! A 1 MiB digest chunk usually spans several copy pieces, and an executable
//! chunk also holds code-fill padding, so no single writer can tell when it
//! is final. Each chunk the copy alone writes counts its writers: one
//! registration token, one per copy piece overlapping it and, when
//! executable, one for code fill. Whichever writer brings the count to zero
//! hashes the chunk and drops its pages while other pieces still run, rather
//! than leaving the whole content to a digest pass after the copy.
use std::sync::atomic::{AtomicI32, Ordering};

use bald_elf_types::SHF_EXECINSTR;
use bald_layout_merge_types::OutputSection;
use bald_output_digest::DIGEST_CHUNK;
use rayon::prelude::*;

use crate::EarlyDigest;
use crate::digest::{EarlyChunks, hash_and_discard_chunks};

pub(crate) struct ChunkGate<'a> {
    pending: Vec<AtomicI32>,
    executable: Vec<bool>,
    chunks: &'a EarlyChunks,
    digest: EarlyDigest<'a>,
    out_base: usize,
}

impl<'a> ChunkGate<'a> {
    pub(crate) fn new(
        chunks: &'a EarlyChunks,
        digest: EarlyDigest<'a>,
        outsecs: &[OutputSection],
        out_base: usize,
    ) -> Self {
        let count = digest.boundary_chunk;
        let mut executable = vec![false; count];
        for section in outsecs.iter().filter(|s| s.flags & SHF_EXECINSTR != 0 && !s.is_nobits() && s.size != 0) {
            let start = section.offset.get() as usize;
            let end = ((start + section.size as usize - 1) / DIGEST_CHUNK + 1).min(count);
            for flag in executable.iter_mut().take(end).skip(start / DIGEST_CHUNK) {
                *flag = true;
            }
        }
        let pending = executable.iter().map(|&exec| AtomicI32::new(1 + i32::from(exec))).collect();
        Self { pending, executable, chunks, digest, out_base }
    }

    /// The gated chunks of `first_byte..end_byte`: those the copy alone
    /// writes, past the ELF header's chunk.
    fn span(&self, (first_byte, end_byte): (usize, usize)) -> impl Iterator<Item = usize> + '_ {
        let first = (first_byte / DIGEST_CHUNK).max(1);
        let end = if end_byte == 0 { 0 } else { ((end_byte - 1) / DIGEST_CHUNK + 1).min(self.digest.boundary_chunk) };
        (first..end).filter(|&chunk| self.chunks.allows(chunk, false))
    }

    /// Count every copy piece's byte range, before any piece runs.
    pub(crate) fn register(&self, pieces: impl Iterator<Item = (usize, usize)>) {
        let mut counts = vec![0i32; self.digest.boundary_chunk];
        for piece in pieces {
            for chunk in self.span(piece) {
                counts[chunk] += 1;
            }
        }
        // A chunk no piece covers keeps its token and waits for the digest
        // after the copy: another writer (such as .eh_frame's) owns it.
        for (chunk, &count) in counts.iter().enumerate().filter(|&(_, &count)| count > 0) {
            self.pending[chunk].fetch_add(count - 1, Ordering::AcqRel);
        }
    }

    /// A copy piece over `first_byte..end_byte` has completed.
    pub(crate) fn piece_done(&self, range: (usize, usize)) {
        for chunk in self.span(range) {
            self.release(chunk);
        }
    }

    /// Code fill has written every executable chunk's padding.
    pub(crate) fn fill_done(&self) {
        (1..self.digest.boundary_chunk)
            .into_par_iter()
            .filter(|&chunk| self.executable[chunk] && self.chunks.allows(chunk, false))
            .for_each(|chunk| self.release(chunk));
    }

    fn release(&self, chunk: usize) {
        if self.pending[chunk].fetch_sub(1, Ordering::AcqRel) == 1 {
            hash_and_discard_chunks(
                self.out_base,
                (chunk, chunk + 1),
                (self.chunks, false),
                self.digest.early_partials,
            );
        }
    }
}
