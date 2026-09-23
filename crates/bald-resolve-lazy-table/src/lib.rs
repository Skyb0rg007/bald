//! Archive definition index with stable command order inside hash shards.
use anyhow::Result;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_types::{NSHARDS, name_confirm, name_hash, same_name};
use rayon::prelude::*;
use std::num::NonZeroU32;
const NO_DEF: u8 = 0;
const BLOOM_WORDS: usize = 1 << 13;

#[inline]
pub fn raise_definition_state(target: &std::sync::atomic::AtomicU8, state: u8) {
    let current = target.load(std::sync::atomic::Ordering::Relaxed);
    if state > current {
        target.store(state, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A compact optional file index for the extraction table. Encoding
/// `index + 1` lets `Option<MemberIndex>` remain four bytes without reserving
/// a valid raw index as a magic value.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct MemberIndex(NonZeroU32);

impl MemberIndex {
    #[inline(always)]
    fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        // SAFETY: the phase-entry check proves `index + 1` is in
        // `1..=u32::MAX`, so the compact optional representation is non-zero.
        Self(unsafe { NonZeroU32::new_unchecked(index as u32 + 1) })
    }

    #[inline]
    pub fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<Option<MemberIndex>>()];

struct LazyEntry {
    confirm: u64,
    name_len: u32,
    any_member: MemberIndex,
    real_member: Option<MemberIndex>,
    state: std::sync::atomic::AtomicU8,
}

/// A resolved table entry. The table is never restructured while drained, so
/// a worklist can carry entries instead of re-probing names.
#[derive(Clone, Copy)]
pub struct EntryRef<'table>(&'table LazyEntry);

impl<'table> EntryRef<'table> {
    #[inline]
    pub fn state(self) -> &'table std::sync::atomic::AtomicU8 {
        &self.0.state
    }

    #[inline]
    pub fn state_and_members(self) -> (u8, MemberIndex, Option<MemberIndex>) {
        (
            self.0.state.load(std::sync::atomic::Ordering::Relaxed),
            self.0.any_member,
            self.0.real_member,
        )
    }

    /// Hint that this entry is about to be read. The drain follows entries in
    /// queue order, which scatters them across the table.
    #[inline(always)]
    pub fn prefetch(self) {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: a prefetch hint for a live reference; it never faults.
        unsafe {
            use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
            _mm_prefetch((self.0 as *const LazyEntry).cast(), _MM_HINT_T0);
        }
    }

    /// Identity of the table entry, stable while the table lives.
    #[inline]
    pub fn key(self) -> usize {
        self.0 as *const LazyEntry as usize
    }

    #[inline]
    pub fn as_match(self) -> LazyMatch<'table> {
        LazyMatch {
            state: &self.0.state,
            member: self.0.any_member,
        }
    }
}

#[derive(Clone, Copy)]
pub struct LazyMatch<'table> {
    pub state: &'table std::sync::atomic::AtomicU8,
    pub member: MemberIndex,
}

pub struct LazyTable {
    shards: Vec<hashbrown::HashTable<LazyEntry>>,
    shard_mask: usize,
    bloom: Vec<u64>,
}

impl LazyTable {
    #[inline]
    fn bloom_slot(hash: u64) -> (usize, u64) {
        let bit = (hash >> 45) as usize;
        (bit >> 6, 1u64 << (bit & 63))
    }

    #[inline]
    pub fn may_contain(&self, hash: u64) -> bool {
        let (word, mask) = Self::bloom_slot(hash);
        self.bloom[word] & mask != 0
    }

    #[inline]
    pub fn find(&self, hash: u64, confirm: u64, name_len: usize) -> Option<LazyMatch<'_>> {
        if !self.may_contain(hash) {
            return None;
        }
        self.shards[(hash as usize) & self.shard_mask]
            .find(confirm, |entry| {
                same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
            })
            .map(|entry| LazyMatch {
                state: &entry.state,
                member: entry.any_member,
            })
    }

    #[inline]
    pub fn entry(&self, hash: u64, confirm: u64, name_len: usize) -> Option<EntryRef<'_>> {
        if !self.may_contain(hash) {
            return None;
        }
        self.shards[(hash as usize) & self.shard_mask]
            .find(confirm, |entry| {
                same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
            })
            .map(EntryRef)
    }

    #[inline]
    pub fn find_name(&self, keys: &NameHashKeys, name: &[u8]) -> Option<LazyMatch<'_>> {
        let hash = name_hash(name);
        if !self.may_contain(hash) {
            return None;
        }
        self.find(hash, name_confirm(keys, name), name.len())
    }

    #[inline]
    pub fn state_and_members(
        &self,
        hash: u64,
        confirm: u64,
        name_len: usize,
    ) -> Option<(u8, MemberIndex, Option<MemberIndex>)> {
        // Drain work is hit-heavy; a Bloom check only adds a load here.
        self.shards[(hash as usize) & self.shard_mask]
            .find(confirm, |entry| {
                same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
            })
            .map(|entry| {
                (
                    entry.state.load(std::sync::atomic::Ordering::Relaxed),
                    entry.any_member,
                    entry.real_member,
                )
            })
    }

    #[inline]
    pub fn raise_existing(
        &self,
        hash: u64,
        confirm: u64,
        name_len: usize,
        state: u8,
    ) -> Result<()> {
        let Some(target) = self.find(hash, confirm, name_len) else {
            return Err(missing_lazy_definition());
        };
        raise_definition_state(target.state, state);
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn missing_lazy_definition() -> anyhow::Error {
    bald_error::internal("lazy definition is missing from its extraction table")
}

/// Preserve the direct scan for small archives; partition only a parallel namespace.
pub fn build_lazy_table<'link, T: ExtractionInput<'link>>(
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
) -> LazyTable {
    let definitions = lazy_metadata.iter().map(|(_, count)| *count).sum();
    let shards =
        bald_performance_policy::extraction::PRODUCTION.lazy_shards(definitions, NSHARDS / 2);
    if shards == 1 {
        build_table::<T, false>(files, lazy_metadata, definitions, 1)
    } else {
        build_table::<T, true>(files, lazy_metadata, definitions, shards)
    }
}

fn build_table<'link, T: ExtractionInput<'link>, const PARTITION: bool>(
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    definition_count: usize,
    shard_count: usize,
) -> LazyTable {
    let bloom: Vec<std::sync::atomic::AtomicU64> = (0..BLOOM_WORDS)
        .map(|_| std::sync::atomic::AtomicU64::new(0))
        .collect();
    let routes: Vec<_> = if PARTITION {
        files
            .par_iter()
            .zip(lazy_metadata)
            .map(|(file, (meta, _))| {
                bald_resolve_extract_types::DefinitionRoutes::for_input(file, meta, shard_count)
            })
            .collect()
    } else {
        Vec::new()
    };
    let shards = (0..shard_count)
        .into_par_iter()
        .map(|shard| {
            let mut table = hashbrown::HashTable::with_capacity(definition_count / shard_count + 1);
            for (file_index, &(metadata, _)) in lazy_metadata.iter().enumerate() {
                let ExtractionView::Summary {
                    syms, lazy: true, ..
                } = files[file_index].extraction_view()
                else {
                    continue;
                };
                let indices = PARTITION.then(|| routes[file_index].shard(shard));
                let count = indices.map_or(syms.len().min(metadata.len()), |v| v.len());
                for position in 0..count {
                    let index = indices.map_or(position, |v| v[position]);
                    let meta = &metadata[index];
                    let real = if PARTITION {
                        matches!(syms[index], LazySym::StrongDef(_))
                    } else {
                        match syms[index] {
                            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
                            LazySym::Def(_) | LazySym::Common(_) => false,
                            LazySym::StrongDef(_) => true,
                        }
                    };
                    let (word, mask) = LazyTable::bloom_slot(meta.h);
                    bloom[word].fetch_or(mask, std::sync::atomic::Ordering::Relaxed);
                    match table.entry(
                        meta.c,
                        |entry: &LazyEntry| {
                            same_name(
                                entry.confirm,
                                entry.name_len as usize,
                                meta.c,
                                meta.len as usize,
                            )
                        },
                        |entry| entry.confirm,
                    ) {
                        hashbrown::hash_table::Entry::Occupied(mut occupied) => {
                            let entry = occupied.get_mut();
                            if real && entry.real_member.is_none() {
                                entry.real_member =
                                    Some(MemberIndex::from_usize_unchecked(file_index));
                            }
                        }
                        hashbrown::hash_table::Entry::Vacant(vacant) => {
                            vacant.insert(LazyEntry {
                                confirm: meta.c,
                                name_len: meta.len,
                                any_member: MemberIndex::from_usize_unchecked(file_index),
                                real_member: real
                                    .then(|| MemberIndex::from_usize_unchecked(file_index)),
                                state: std::sync::atomic::AtomicU8::new(NO_DEF),
                            });
                        }
                    }
                }
            }
            table
        })
        .collect::<Vec<_>>();
    LazyTable {
        shard_mask: shards.len() - 1,
        shards,
        bloom: bloom.into_iter().map(|word| word.into_inner()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Input<'a> {
        syms: &'a [LazySym<'a>],
        meta: &'a [GsymMeta],
    }
    impl<'a> ExtractionInput<'a> for Input<'a> {
        fn extraction_view(&self) -> ExtractionView<'_, 'a> {
            ExtractionView::Summary {
                name: "test",
                data: &[],
                syms: self.syms,
                meta: self.meta,
                lazy: true,
            }
        }
    }

    #[test]
    fn direct_and_partitioned_tables_preserve_first_member_and_strong_upgrade() {
        let keys = bald_input_name::NameHashContext::default();
        let syms = [
            vec![
                LazySym::Def(b"x"),
                LazySym::Common(b"y"),
                LazySym::WeakUndef(b"z"),
            ],
            vec![LazySym::StrongDef(b"x"), LazySym::StrongDef(b"y")],
            vec![LazySym::StrongDef(b"x"), LazySym::StrongUndef(b"z")],
        ];
        let metadata: Vec<Vec<_>> = syms
            .iter()
            .map(|syms| {
                syms.iter()
                    .map(|sym| {
                        let name = match sym {
                            LazySym::Def(n)
                            | LazySym::Common(n)
                            | LazySym::StrongDef(n)
                            | LazySym::StrongUndef(n)
                            | LazySym::WeakUndef(n) => *n,
                        };
                        GsymMeta {
                            len: name.len() as u32,
                            _pad: 0,
                            h: name_hash(name),
                            c: name_confirm(keys.keys(), name),
                        }
                    })
                    .collect()
            })
            .collect();
        let files: Vec<_> = syms
            .iter()
            .zip(&metadata)
            .map(|(syms, meta)| Input { syms, meta })
            .collect();
        let meta: Vec<_> = metadata
            .iter()
            .zip([2, 2, 1])
            .map(|(meta, count)| (meta.as_slice(), count))
            .collect();
        let direct = build_table::<_, false>(&files, &meta, 5, 1);
        let partitioned = build_table::<_, true>(&files, &meta, 5, 8);
        for table in [&direct, &partitioned] {
            for name in [b"x".as_slice(), b"y"] {
                let (state, any, real) = table
                    .state_and_members(name_hash(name), name_confirm(keys.keys(), name), name.len())
                    .unwrap();
                assert_eq!(state, NO_DEF);
                assert_eq!(any.index(), 0);
                assert_eq!(real.unwrap().index(), 1);
            }
            assert!(table.find_name(keys.keys(), b"z").is_none());
        }
    }
}
