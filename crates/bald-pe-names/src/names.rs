//! Ordered construction of read-only PE name tables across independent shards.
use bald_name_table::hash_slice as hash;
use hashbrown::HashTable;
use rayon::prelude::*;

const SHARDS: usize = 32;
#[derive(Clone, Copy)]
struct Entry<'a, V> {
    hash: u64,
    name: &'a [u8],
    value: V,
}
pub struct NameMap<'a, V> {
    shards: Vec<HashTable<Entry<'a, V>>>,
}
fn shard(hash: u64) -> usize {
    (hash >> 59) as usize
}
impl<'a, V: Copy + Send + Sync> NameMap<'a, V> {
    pub fn from_groups(groups: &[Vec<(&'a [u8], V)>], merge: impl Fn(&mut V, V) + Sync) -> Self {
        Self::build(groups, merge, hash)
    }
    fn build(
        groups: &[Vec<(&'a [u8], V)>],
        merge: impl Fn(&mut V, V) + Sync,
        hash: impl Fn(&[u8]) -> u64 + Sync,
    ) -> Self {
        let count: usize = groups.iter().map(Vec::len).sum();
        if count < 16384 || rayon::current_num_threads() == 1 {
            let mut table: HashTable<Entry<'a, V>> = HashTable::with_capacity(count);
            for group in groups {
                for &(name, value) in group {
                    let hash = hash(name);
                    if let Some(previous) = table.find_mut(hash, |old| old.name == name) {
                        merge(&mut previous.value, value);
                    } else {
                        table.insert_unique(hash, Entry { hash, name, value }, |entry| entry.hash);
                    }
                }
            }
            return Self {
                shards: vec![table],
            };
        }
        let shards = SHARDS;
        // Coarse indexed batches limit temporary allocations, and retain object
        // and symbol order within each shard without a global sort or lock.
        let batches: Vec<_> = groups
            .par_chunks(64)
            .map(|batch| {
                // Start near the expected per-shard size instead of growing
                // every bucket from zero. Skewed hashes still grow normally.
                let capacity = batch.iter().map(Vec::len).sum::<usize>().div_ceil(shards);
                let mut buckets: [Vec<Entry<'a, V>>; SHARDS] =
                    std::array::from_fn(|_| Vec::with_capacity(capacity));
                for group in batch {
                    for &(name, value) in group {
                        let hash = hash(name);
                        buckets[shard(hash) & (shards - 1)].push(Entry { hash, name, value });
                    }
                }
                buckets
            })
            .collect();
        let shards = (0..shards)
            .into_par_iter()
            .map(|index| {
                let capacity: usize = batches.iter().map(|batch| batch[index].len()).sum();
                let mut table: HashTable<Entry<'a, V>> = HashTable::with_capacity(capacity);
                for batch in &batches {
                    for &entry in &batch[index] {
                        if let Some(previous) =
                            table.find_mut(entry.hash, |old| old.name == entry.name)
                        {
                            merge(&mut previous.value, entry.value);
                        } else {
                            table.insert_unique(entry.hash, entry, |entry| entry.hash);
                        }
                    }
                }
                table
            })
            .collect();
        Self { shards }
    }
    /// Reuse partitioning and cached name hashes when a later stage changes
    /// definition values. Each input key is already unique within its shard.
    pub fn filter_map<T: Copy + Send + Sync>(
        self,
        map: impl Fn(V) -> Option<T> + Sync,
    ) -> NameMap<'a, T> {
        let shards = self
            .shards
            .into_par_iter()
            .map(|source| {
                let mut table = HashTable::with_capacity(source.len());
                for entry in source.iter() {
                    if let Some(value) = map(entry.value) {
                        table.insert_unique(
                            entry.hash,
                            Entry {
                                hash: entry.hash,
                                name: entry.name,
                                value,
                            },
                            |entry| entry.hash,
                        );
                    }
                }
                table
            })
            .collect();
        NameMap { shards }
    }

    pub fn get(&self, name: &[u8]) -> Option<&V> {
        self.get_hashed(name, hash(name))
    }
    fn get_hashed(&self, name: &[u8], hash: u64) -> Option<&V> {
        self.shards[shard(hash) & (self.shards.len() - 1)]
            .find(hash, |entry| entry.name == name)
            .map(|entry| &entry.value)
    }
    pub fn len(&self) -> usize {
        self.shards.iter().map(HashTable::len).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.shards.iter().all(HashTable::is_empty)
    }
    pub fn contains_key(&self, name: &[u8]) -> bool {
        self.get(name).is_some()
    }
    pub fn insert(&mut self, name: &'a [u8], value: V) {
        self.insert_with(name, value, true);
    }
    pub fn insert_if_absent(&mut self, name: &'a [u8], value: V) {
        self.insert_with(name, value, false);
    }
    /// Remove a section-backed binding superseded by a command-line absolute.
    pub fn remove(&mut self, name: &[u8]) -> Option<V> {
        let hash = hash(name);
        let index = shard(hash) & (self.shards.len() - 1);
        self.shards[index]
            .find_entry(hash, |entry| entry.name == name)
            .ok()
            .map(|entry| entry.remove().0.value)
    }
    fn insert_with(&mut self, name: &'a [u8], value: V, replace: bool) {
        let hash = hash(name);
        let index = shard(hash) & (self.shards.len() - 1);
        let table = &mut self.shards[index];
        if let Some(entry) = table.find_mut(hash, |entry| entry.name == name) {
            if replace {
                entry.value = value;
            }
        } else {
            table.insert_unique(hash, Entry { hash, name, value }, |entry| entry.hash);
        }
    }
    pub fn par_values(&self) -> impl ParallelIterator<Item = &V> {
        self.shards
            .par_iter()
            .flat_map_iter(|shard| shard.iter().map(|entry| &entry.value))
    }
    /// Every name with its value, in no particular order.
    pub fn par_iter(&self) -> impl ParallelIterator<Item = (&'a [u8], &V)> {
        self.shards
            .par_iter()
            .flat_map_iter(|shard| shard.iter().map(|entry| (entry.name, &entry.value)))
    }
    /// Every name with its value, without entering the worker pool.
    pub fn entries(&self) -> impl Iterator<Item = (&'a [u8], &V)> {
        self.shards
            .iter()
            .flat_map(|shard| shard.iter().map(|entry| (entry.name, &entry.value)))
    }
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.shards
            .iter_mut()
            .flat_map(|shard| shard.iter_mut().map(|entry| &mut entry.value))
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.shards
            .iter()
            .flat_map(|shard| shard.iter().map(|entry| &entry.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remapping_preserves_partition_lookup_and_filters_values() {
        for count in [0usize, 17, 17000] {
            let names: Vec<_> = (0..count)
                .map(|i| format!("remapped-{i}").into_bytes())
                .collect();
            let groups = vec![
                names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| (name.as_slice(), i))
                    .collect(),
            ];
            let original = NameMap::from_groups(&groups, |_, _| {});
            let mut mapped =
                original.filter_map(|value| (value % 2 == 0).then_some(value as u64 * 3));
            for (i, name) in names.iter().enumerate() {
                assert_eq!(
                    mapped.get(name).copied(),
                    (i % 2 == 0).then_some(i as u64 * 3)
                );
            }
            assert_eq!(mapped.len(), count.div_ceil(2));
            mapped.insert(b"synthetic", 42);
            assert_eq!(mapped.get(b"synthetic"), Some(&42));
        }
    }

    #[test]
    fn late_synthetic_names_grow_tables_and_obey_replacement_policy() {
        let names: Vec<_> = (0..10000)
            .map(|i| format!("late-{i}").into_bytes())
            .collect();
        let mut map = NameMap::from_groups(&[], |_: &mut usize, _| {});
        assert!(map.is_empty());
        for (i, name) in names.iter().enumerate() {
            map.insert_if_absent(name, i);
            map.insert_if_absent(name, usize::MAX);
        }
        for (i, name) in names.iter().enumerate() {
            assert_eq!(map.get(name), Some(&i));
        }
        map.insert(&names[17], 23);
        assert_eq!(map.get(&names[17]), Some(&23));
        assert_eq!(map.len(), names.len());
        assert!(!map.contains_key(b"missing"));
    }

    #[test]
    fn ordered_merges_match_scalar_even_when_every_hash_collides() {
        let names: Vec<_> = (0..73)
            .map(|i| format!("symbol-{i}").into_bytes())
            .collect();
        let groups: Vec<_> = (0..1777)
            .map(|i| {
                if i % 11 == 0 {
                    return Vec::new();
                }
                (0..17)
                    .map(|j| {
                        (
                            names[(i * 11 + j * 5) % names.len()].as_slice(),
                            (i * 17 + j) as u64,
                        )
                    })
                    .collect()
            })
            .collect();
        let merge = |old: &mut u64, new: u64| {
            *old = old.wrapping_mul(37).wrapping_add(new);
        };
        for workers in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            pool.install(|| {
                for count in [0, 3, groups.len()] {
                    let groups = &groups[..count];
                    let mut reference = rustc_hash::FxHashMap::default();
                    for group in groups {
                        for &(name, value) in group {
                            reference
                                .entry(name)
                                .and_modify(|old| merge(old, value))
                                .or_insert(value);
                        }
                    }
                    for collide in [false, true] {
                        let map =
                            NameMap::build(
                                groups,
                                merge,
                                |name| if collide { 0 } else { hash(name) },
                            );
                        for (name, expected) in &reference {
                            assert_eq!(
                                map.get_hashed(name, if collide { 0 } else { hash(name) }),
                                Some(expected)
                            );
                        }
                        assert_eq!(map.values().count(), reference.len());
                    }
                }
            });
        }
    }
}
