//! Phase-1 global-symbol occurrences: what resolution walks per shard.
use bald_input_types::{FileRef, NAME_SHARDS};
use bald_parallel_write::prefetch_read;
use std::sync::atomic::{AtomicU32, Ordering};

/// One global-symbol occurrence from phase 1: symbol index, final (post
/// --wrap) name length, and keyed identity. Its deterministic route is already
/// represented by which shard slice owns the entry, so it is not stored.
pub struct Occ {
    pub sym: u32,
    /// Name byte length; the slice itself is rebuilt from the symbol's
    /// strtab offset in phase 2 (16-byte entries instead of 40 — these
    /// tables are fresh arena pages, and pages are faults).
    name_len: OccNameLength,
    /// Keyed identity for an original name, or the direct side-table index
    /// for a wrapped name. The private discriminant above controls access.
    identity_or_wrapped: u64,
    /// The name's archive-name table key (zero: none), from phase 1.
    key: u32,
    /// The shard-local number resolution's first pass gives the name.
    local: AtomicU32,
}

/// Input parsing rejects string tables large enough to produce `u32::MAX`,
/// so that otherwise-unreachable value denotes a --wrap side-table name.
/// Keeping the encoding private keeps it from escaping as a section or
/// symbol index, and keeps the 16-byte occurrence record.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct OccNameLength(u32);

impl OccNameLength {
    const WRAPPED: Self = Self(u32::MAX);

    #[inline(always)]
    const fn original(length: u32) -> Self {
        debug_assert!(length != u32::MAX);
        Self(length)
    }

    #[inline(always)]
    const fn original_len(self) -> Option<usize> {
        if self.0 == Self::WRAPPED.0 { None } else { Some(self.0 as usize) }
    }
}

#[derive(Clone, Copy)]
pub enum OccName {
    Original { len: usize, confirm: u64 },
    Wrapped { index: usize },
}

impl Occ {
    #[inline(always)]
    pub const fn original(sym: u32, name_len: u32, confirm: u64, key: u32) -> Self {
        Self {
            sym,
            name_len: OccNameLength::original(name_len),
            identity_or_wrapped: confirm,
            key,
            local: AtomicU32::new(0),
        }
    }

    #[inline]
    pub const fn wrapped(sym: u32, index: u32, key: u32) -> Self {
        Self { sym, name_len: OccNameLength::WRAPPED, identity_or_wrapped: index as u64, key, local: AtomicU32::new(0) }
    }

    /// The name's archive-name table key, or zero.
    #[inline(always)]
    pub fn key(&self) -> u32 {
        self.key
    }

    /// The shard-local number `set_local` recorded.
    #[inline(always)]
    pub fn local(&self) -> u32 {
        self.local.load(Ordering::Relaxed)
    }

    /// Record the name's shard-local number; the shard owning the name
    /// alone writes it.
    #[inline(always)]
    pub fn set_local(&self, local: u32) {
        self.local.store(local, Ordering::Relaxed);
    }

    #[inline]
    pub fn name(&self) -> OccName {
        match self.name_len.original_len() {
            Some(len) => OccName::Original { len, confirm: self.identity_or_wrapped },
            None => OccName::Wrapped { index: self.identity_or_wrapped as usize },
        }
    }
}

const _: [(); 24] = [(); std::mem::size_of::<Occ>()];

pub type FileOccurrences<'link> = (&'link [Occ], &'link [u32; NAME_SHARDS + 1]);

/// Ordinary occurrences rebuild their name from the input string table;
/// wrapped names live in retained storage, so they carry the slice and
/// its recomputed routing keys here.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WrappedOccurrence<'link> {
    pub sym: u32,
    pub name: &'link [u8],
    pub hash: u64,
    pub confirm: u64,
}

const _: [(); size_of::<WrappedOccurrence<'static>>()] = [(); size_of::<(u32, &'static [u8], u64, u64)>()];

/// Occurrences ahead of the resolving walk whose symbol records are fetched.
const SYMBOL_AHEAD: usize = 16;
/// Files ahead whose occurrence-offset row is fetched; the first occurrence
/// and the symbol-table header are fetched half as far ahead.
const FILE_AHEAD: usize = 8;

/// A second walk over one shard's occurrences, kept a fixed distance ahead
/// of the memory-latency-bound resolving walk, prefetching the symbol
/// records, occurrence slices and COMDAT flags it will read. Only large
/// links run it (`prefetch_ahead`).
struct Cursor<'a, 'link> {
    files: &'a [FileRef<'link>],
    per_file: &'a [FileOccurrences<'link>],
    shard: usize,
    /// The file `rest` belongs to (`usize::MAX` before the first).
    file: usize,
    rest: &'a [Occ],
}

impl<'a, 'link> Cursor<'a, 'link> {
    fn new(files: &'a [FileRef<'link>], per_file: &'a [FileOccurrences<'link>], shard: usize) -> Self {
        Self { files, per_file, shard, file: usize::MAX, rest: &[] }
    }

    /// The next occurrence and its file, or `None` past the last.
    #[inline(always)]
    fn next(&mut self) -> Option<(usize, &'a Occ)> {
        loop {
            if let Some((occ, rest)) = self.rest.split_first() {
                self.rest = rest;
                return Some((self.file, occ));
            }
            if !self.next_file() {
                return None;
            }
        }
    }

    #[inline(never)]
    fn next_file(&mut self) -> bool {
        let file = self.file.wrapping_add(1);
        let Some((occs, offsets)) = self.per_file.get(file) else {
            self.file = self.per_file.len();
            return false;
        };
        self.file = file;
        self.rest = occs.get(offsets[self.shard] as usize..offsets[self.shard + 1] as usize).unwrap_or(&[]);
        true
    }
}

pub struct Lookahead<'a, 'link> {
    symbols: Cursor<'a, 'link>,
}

impl<'a, 'link> Lookahead<'a, 'link> {
    pub fn new(files: &'a [FileRef<'link>], per_file: &'a [FileOccurrences<'link>], shard: usize) -> Self {
        let mut ahead = Self { symbols: Cursor::new(files, per_file, shard) };
        for _ in 0..SYMBOL_AHEAD {
            ahead.step();
        }
        ahead
    }

    #[inline(always)]
    pub fn step(&mut self) {
        let cursor = &mut self.symbols;
        let before = cursor.file;
        if let Some((file, occ)) = cursor.next() {
            if file != before {
                Self::prefetch_files(cursor, file);
            }
            if let Some(sym) = cursor.files[file].symbols.get(occ.sym as usize) {
                prefetch_read(sym);
            }
        }
    }

    #[inline(never)]
    fn prefetch_files(cursor: &Cursor<'a, 'link>, file: usize) {
        let s = cursor.shard;
        if let Some((_, far)) = cursor.per_file.get(file + FILE_AHEAD) {
            prefetch_read(&far[s]);
        }
        let near = file + FILE_AHEAD / 2;
        if let Some((occs, offsets)) = cursor.per_file.get(near)
            && let Some(first) = occs.get(offsets[s] as usize)
        {
            prefetch_read(first);
        }
        if let Some(object) = cursor.files.get(near) {
            prefetch_read(&object.symbols);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Occ, OccName};

    #[test]
    fn occurrence_name_state_round_trips_without_growing_the_record() {
        let occurrence = Occ::original(3, 17, 23, 5);
        assert!(matches!(occurrence.name(), OccName::Original { len: 17, confirm: 23 }));
        assert_eq!(occurrence.key(), 5);
        occurrence.set_local(9);
        assert_eq!(occurrence.local(), 9);
        assert!(matches!(Occ::wrapped(3, 7, 0).name(), OccName::Wrapped { index: 7 }));
    }
}
