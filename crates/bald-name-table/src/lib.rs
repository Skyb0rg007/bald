//! Collision-safe byte-name interning with caller-owned storage and IDs.
//! Compact external IDs and inline borrowed/owned keys keep their own layouts.

use hashbrown::HashTable;
use std::hash::{Hash, Hasher};

/// Raw-byte convention used by Mach-O's cached hashes.
#[inline]
pub fn hash_bytes(name: &[u8]) -> u64 {
    let mut hash = rustc_hash::FxHasher::default();
    hash.write(name);
    hash.finish()
}

/// Rust slice convention used by PE: includes the slice's length prefix.
/// These hashes must not be mixed with `hash_bytes` hashes in one index.
#[inline]
pub fn hash_slice(name: &[u8]) -> u64 {
    let mut hash = rustc_hash::FxHasher::default();
    name.hash(&mut hash);
    hash.finish()
}

pub trait NameEntry<Storage> {
    type Id: Copy;
    fn name<'a>(&'a self, storage: &'a Storage) -> &'a [u8];
    fn hash(&self, storage: &Storage) -> u64;
    fn id(&self) -> Self::Id;
}

#[inline]
pub fn find<E: NameEntry<S>, S>(
    table: &HashTable<E>,
    storage: &S,
    hash: u64,
    name: &[u8],
) -> Option<E::Id> {
    table
        .find(hash, |entry| entry.name(storage) == name)
        .map(NameEntry::id)
}

/// `hash` uses the caller's consistent name-hash convention. `insert` runs
/// only on a miss, allowing borrowed names to avoid allocations on hits.
/// It may reject ID exhaustion before changing storage. Cached entry hashes
/// are reused during table growth; equality always checks the original bytes.
#[inline]
pub fn intern<E: NameEntry<S>, S, N: AsRef<[u8]>>(
    table: &mut HashTable<E>,
    storage: &mut S,
    hash: u64,
    name: N,
    insert: impl FnOnce(&mut S, N, usize) -> Option<E>,
) -> Option<E::Id> {
    if let Some(id) = find(table, storage, hash, name.as_ref()) {
        return Some(id);
    }
    let entry = insert(storage, name, table.len())?;
    let id = entry.id();
    table.insert_unique(hash, entry, |entry| entry.hash(storage));
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Entry {
        name: Vec<u8>,
        id: usize,
    }
    impl NameEntry<()> for Entry {
        type Id = usize;
        fn name<'a>(&'a self, _: &'a ()) -> &'a [u8] {
            &self.name
        }
        fn hash(&self, _: &()) -> u64 {
            7
        }
        fn id(&self) -> usize {
            self.id
        }
    }

    #[test]
    fn collisions_growth_hits_and_rejected_insertions() {
        let mut table = HashTable::new();
        for id in 0..300usize {
            let name = id.to_le_bytes();
            assert_eq!(
                intern(&mut table, &mut (), 7, &name, |_, name, id| {
                    Some(Entry {
                        name: name.to_vec(),
                        id,
                    })
                }),
                Some(id)
            );
        }
        for id in 0..300usize {
            assert_eq!(
                intern(&mut table, &mut (), 7, id.to_le_bytes(), |_, _, _| {
                    panic!("an existing name must not allocate or consume an ID")
                }),
                Some(id)
            );
        }
        assert_eq!(intern(&mut table, &mut (), 7, b"new", |_, _, _| None), None);
        assert_eq!(table.len(), 300);
        assert_eq!(find(&table, &(), 7, b"new"), None);
    }
}
