//! Compact archive-map identities with mutable weak/defined classification.
use hashbrown::{HashTable, hash_table::Entry};
use rustc_hash::FxBuildHasher;
use std::hash::BuildHasher;

struct Skip {
    key: usize,
    member: u32,
    weak: bool,
}
impl Skip {
    fn hash(&self) -> u64 {
        FxBuildHasher.hash_one((self.key, self.member as usize))
    }
}
#[derive(Default)]
pub(super) struct Skipped(HashTable<Skip>);
impl Skipped {
    pub(super) fn reserve(&mut self, names: usize) {
        self.0.reserve(names.saturating_mul(2), Skip::hash);
    }
    pub(super) fn insert(&mut self, key: usize, member: usize, weak: bool) {
        let hash = FxBuildHasher.hash_one((key, member));
        match self.0.entry(
            hash,
            |row| row.key == key && row.member as usize == member,
            Skip::hash,
        ) {
            Entry::Occupied(mut entry) => entry.get_mut().weak = weak,
            Entry::Vacant(entry) => {
                entry.insert(Skip {
                    key,
                    // Extraction validates the input count before building scan order.
                    member: u32::try_from(member).expect("validated archive member index"),
                    weak,
                });
            }
        }
    }
    pub(super) fn contains(&self, key: usize, member: usize) -> bool {
        self.0
            .find(FxBuildHasher.hash_one((key, member)), |row| {
                row.key == key && row.member as usize == member
            })
            .is_some()
    }
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
    pub(super) fn retain_strong(&mut self) {
        self.0.retain(|row| !row.weak);
    }
}
