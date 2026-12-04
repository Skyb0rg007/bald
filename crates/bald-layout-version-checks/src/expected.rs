//! The names `--no-undefined-version` asks about, each with its lazy
//! definition, in a table built in parallel: a large shared library's script
//! lists hundreds of thousands of names.
use hashbrown::HashTable;
use rayon::prelude::*;
use std::borrow::Cow;
use std::hash::BuildHasher as _;
use std::sync::atomic::AtomicU8;

/// Shards are picked by middle hash bits, which hashbrown uses for neither
/// its bucket index (low bits) nor its control bytes (top bits).
const SHARD_BITS: u32 = 4;
const SHARD_SHIFT: u32 = 32;

fn hash(name: &[u8]) -> u64 {
    rustc_hash::FxBuildHasher.hash_one(name)
}

fn shard(hash: u64) -> usize {
    (hash >> SHARD_SHIFT) as usize & ((1 << SHARD_BITS) - 1)
}

#[derive(Default)]
pub(crate) struct Expected<'a> {
    names: Vec<Cow<'a, [u8]>>,
    slots: Vec<AtomicU8>,
    /// Indexes into `names`, the first spelling of each name only.
    shards: Vec<HashTable<u32>>,
}

impl<'a> Expected<'a> {
    pub(crate) fn new(names: Vec<Cow<'a, [u8]>>, initial: u8) -> Self {
        let hashes: Vec<u64> = names.par_iter().map(|name| hash(name)).collect();
        let shards = (0..1usize << SHARD_BITS)
            .into_par_iter()
            .map(|which| {
                let mut table = HashTable::new();
                for (index, &key) in hashes.iter().enumerate().filter(|&(_, &key)| shard(key) == which) {
                    let name = &names[index];
                    if table.find(key, |&other: &u32| names[other as usize] == *name).is_none() {
                        table.insert_unique(key, index as u32, |&other| hashes[other as usize]);
                    }
                }
                table
            })
            .collect();
        let slots = (0..names.len()).map(|_| AtomicU8::new(initial)).collect();
        Self { names, slots, shards }
    }

    pub(crate) fn get(&self, name: &[u8]) -> Option<&AtomicU8> {
        if self.names.is_empty() {
            return None;
        }
        let key = hash(name);
        let &index = self.shards[shard(key)].find(key, |&other| *self.names[other as usize] == *name)?;
        Some(&self.slots[index as usize])
    }

    pub(crate) fn contains_key(&self, name: &[u8]) -> bool {
        self.get(name).is_some()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Every listed spelling, repeats included.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.names.iter().map(|name| name.as_ref())
    }
}
