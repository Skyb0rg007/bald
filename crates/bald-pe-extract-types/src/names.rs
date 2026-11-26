//! Archive symbol-name IDs, dense in first-interning order. The table is
//! sharded by hash so large batches (archive indexes, every eager object's
//! symbols) intern in parallel while assigning exactly the IDs that serial
//! interning in batch order would.

use rayon::prelude::*;
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const SHARD_BITS: u32 = 6;
const SHARDS: usize = 1 << SHARD_BITS;
/// Smaller batches are not worth routing through the shards in parallel.
const PARALLEL_MIN: usize = 16 * 1024;
/// Marks an entry a running batch inserted; the low bits hold the batch
/// position of its first occurrence until the batch assigns final IDs.
const PENDING: usize = 1 << (usize::BITS - 1);

pub(crate) struct ArchiveName<'a> {
    hash: u64,
    pub(crate) name: Cow<'a, [u8]>,
    pub(crate) id: usize,
}
impl bald_name_table::NameEntry<()> for ArchiveName<'_> {
    type Id = usize;
    fn name<'a>(&'a self, _: &'a ()) -> &'a [u8] {
        &self.name
    }
    fn hash(&self, _: &()) -> u64 {
        self.hash
    }
    fn id(&self) -> usize {
        self.id
    }
}

type Shard<'a> = hashbrown::HashTable<ArchiveName<'a>>;

pub struct ArchiveNames<'a> {
    pub(crate) shards: Vec<Shard<'a>>,
    count: usize,
    import_names: Vec<(usize, Cow<'a, [u8]>)>,
}
impl Default for ArchiveNames<'_> {
    fn default() -> Self {
        Self { shards: (0..SHARDS).map(|_| Shard::new()).collect(), count: 0, import_names: Vec::new() }
    }
}

/// hashbrown probes with a hash's low bits and tags buckets with its top
/// seven, so pick the shard from a remix of every bit instead of a fixed
/// field that would leave those tags or buckets without entropy.
fn shard(hash: u64) -> usize {
    (hash.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (u64::BITS - SHARD_BITS)) as usize
}

impl<'a> ArchiveNames<'a> {
    pub fn symbol_count(&self) -> usize {
        self.count
    }
    pub(crate) fn hash(name: &[u8]) -> u64 {
        bald_name_table::hash_slice(name)
    }
    /// Every interned name with its ID, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (usize, &[u8])> {
        self.shards.iter().flat_map(|shard| shard.iter().map(|entry| (entry.id, &*entry.name)))
    }
    /// [`Self::iter`], one shard at a time across threads.
    pub fn par_iter(&self) -> impl rayon::iter::ParallelIterator<Item = (usize, &[u8])> {
        use rayon::iter::{IntoParallelRefIterator as _, ParallelIterator as _};
        self.shards.par_iter().flat_map_iter(|shard| shard.iter().map(|entry| (entry.id, &*entry.name)))
    }
    /// Import slot spellings, recorded only when a new name is inserted.
    /// GNU's auto-import planner need not revisit every ordinary symbol.
    pub(crate) fn import_names(&self) -> impl ExactSizeIterator<Item = (usize, &Cow<'a, [u8]>)> {
        self.import_names.iter().map(|(id, name)| (*id, name))
    }
    pub fn lookup(&self, name: &[u8]) -> Option<usize> {
        self.lookup_hashed(name, Self::hash(name))
    }
    pub(crate) fn lookup_hashed(&self, name: &[u8], hash: u64) -> Option<usize> {
        bald_name_table::find(&self.shards[shard(hash)], &(), hash, name)
    }
    pub fn intern(&mut self, name: &[u8]) -> usize {
        match self.lookup(name) {
            Some(id) => id,
            None => self.intern_owned(name.to_vec()),
        }
    }
    #[cfg(test)]
    pub(crate) fn intern_borrowed(&mut self, name: &'a [u8]) -> usize {
        self.intern_cow(Cow::Borrowed(name))
    }
    pub fn intern_owned(&mut self, name: Vec<u8>) -> usize {
        self.intern_cow(Cow::Owned(name))
    }
    pub(crate) fn intern_cow(&mut self, name: Cow<'a, [u8]>) -> usize {
        let hash = Self::hash(&name);
        self.intern_hashed(name, hash)
    }
    pub(crate) fn intern_hashed(&mut self, name: Cow<'a, [u8]>, hash: u64) -> usize {
        if let Some(id) = self.lookup_hashed(&name, hash) {
            return id;
        }
        self.insert_missing_hashed(name, hash)
    }

    /// Insert a spelling whose hash lookup already proved it absent. The
    /// caller must not insert that spelling between lookup and insertion.
    #[inline]
    pub(crate) fn insert_missing_hashed(&mut self, name: Cow<'a, [u8]>, hash: u64) -> usize {
        let id = self.count;
        self.count += 1;
        if name.starts_with(b"__imp_") {
            self.record_import_name(id, name.clone());
        }
        self.shards[shard(hash)].insert_unique(hash, ArchiveName { hash, name, id }, |e| e.hash);
        id
    }

    #[cold]
    #[inline(never)]
    fn record_import_name(&mut self, id: usize, name: Cow<'a, [u8]>) {
        self.import_names.push((id, name));
    }

    /// Intern `names` in order: the result, and every ID assigned, equals
    /// interning each name serially.
    pub fn intern_all(&mut self, names: Vec<Cow<'a, [u8]>>) -> Vec<usize> {
        if names.len() < PARALLEL_MIN || u32::try_from(names.len()).is_err() {
            return names.into_iter().map(|name| self.intern_cow(name)).collect();
        }
        let hashes: Vec<u64> = names.par_iter().map(|name| Self::hash(name)).collect();
        // Route batch positions to shards, keeping batch order in each shard.
        let chunk = names.len().div_ceil(rayon::current_num_threads() * 4);
        let routed: Vec<Vec<Vec<u32>>> = hashes
            .par_chunks(chunk)
            .enumerate()
            .map(|(index, hashes)| {
                let mut routes = vec![Vec::new(); SHARDS];
                for (offset, &hash) in hashes.iter().enumerate() {
                    routes[shard(hash)].push((index * chunk + offset) as u32);
                }
                routes
            })
            .collect();
        // Each shard resolves its names in batch order. A name new to the
        // table is inserted once, tagged with its first batch position.
        let first = (0..names.len()).map(|_| AtomicBool::new(false)).collect::<Vec<_>>();
        let resolved: Vec<Vec<(u32, usize)>> = self
            .shards
            .par_iter_mut()
            .enumerate()
            .map(|(index, table)| {
                let mut out = Vec::new();
                for &position in routed.iter().flat_map(|routes| &routes[index]) {
                    let at = position as usize;
                    let (hash, name) = (hashes[at], &names[at]);
                    let id = match bald_name_table::find(table, &(), hash, name) {
                        Some(id) => id,
                        None => {
                            first[at].store(true, Ordering::Relaxed);
                            let id = PENDING | at;
                            let name = name.clone();
                            table.insert_unique(hash, ArchiveName { hash, name, id }, |e| e.hash);
                            id
                        }
                    };
                    out.push((position, id));
                }
                out
            })
            .collect();
        // New IDs follow first occurrences in batch order.
        let first: Vec<bool> = first.into_iter().map(AtomicBool::into_inner).collect();
        let starts: Vec<usize> = first
            .par_chunks(chunk)
            .map(|chunk| chunk.iter().filter(|&&new| new).count())
            .collect::<Vec<_>>()
            .into_iter()
            .scan(self.count, |next, count| {
                let start = *next;
                *next += count;
                Some(start)
            })
            .collect();
        let new_ids: Vec<usize> = first
            .par_chunks(chunk)
            .zip(starts)
            .flat_map_iter(|(chunk, mut next)| {
                chunk.iter().map(move |&new| {
                    next += usize::from(new);
                    next.wrapping_sub(1)
                })
            })
            .collect();
        let ids = (0..names.len()).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>();
        let import_names = std::sync::Mutex::new(Vec::new());
        self.shards.par_iter_mut().zip(resolved).for_each(|(table, resolved)| {
            for (position, id) in resolved {
                let at = position as usize;
                let id = if id & PENDING != 0 {
                    let final_id = new_ids[id & !PENDING];
                    if id & !PENDING == at {
                        let entry =
                            table.find_mut(hashes[at], |e| e.id == id).expect("a pending name stays in its shard");
                        entry.id = final_id;
                        if entry.name.starts_with(b"__imp_") {
                            import_names
                                .lock()
                                .expect("import names are only collected")
                                .push((final_id, entry.name.clone()));
                        }
                    }
                    final_id
                } else {
                    id
                };
                ids[at].store(id, Ordering::Relaxed);
            }
        });
        let mut import_names = import_names.into_inner().expect("import names are only collected");
        import_names.sort_unstable_by_key(|&(id, _)| id);
        self.import_names.extend(import_names);
        self.count += first.iter().filter(|&&new| new).count();
        ids.into_iter().map(AtomicUsize::into_inner).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_and_parallel_batches_cache_import_names_once_with_final_ids() {
        let mut names = ArchiveNames::default();
        let seeded = names.intern(b"__imp_seeded");
        assert_eq!(names.intern(b"__imp_seeded"), seeded);
        let batch = (0..20_000)
            .map(|i| {
                Cow::Owned(if i % 997 == 0 {
                    b"__imp_later".to_vec()
                } else if i % 991 == 0 {
                    b"__imp_seeded".to_vec()
                } else {
                    format!("ordinary{i}").into_bytes()
                })
            })
            .collect();
        names.intern_all(batch);
        let slots = names.import_names().map(|(id, name)| (id, name.to_vec())).collect::<Vec<_>>();
        assert_eq!(slots.len(), 2);
        for (id, name) in &slots {
            assert_eq!(names.lookup(name), Some(*id));
            assert_eq!(id & PENDING, 0, "a pending batch ID cannot escape");
        }
        let aliases = crate::auto_import::aliases(&mut names);
        for (slot, name) in slots {
            let public = names.lookup(&name[6..]).expect("bare names are interned before lazy references");
            assert_eq!(aliases.get(&public), Some(&slot));
        }
    }

    #[test]
    fn batches_assign_serial_ids() {
        let name = |i: usize| format!("sym{}", (i * 7919) % 40_000).into_bytes();
        let mut serial = ArchiveNames::default();
        let mut batched = ArchiveNames::default();
        for i in 0..1000 {
            assert_eq!(serial.intern_owned(name(i)), batched.intern_owned(name(i)));
        }
        let batch: Vec<Vec<u8>> = (500..60_000).map(name).collect();
        let expected: Vec<usize> = batch.iter().map(|n| serial.intern(n)).collect();
        let owned = batch.into_iter().map(Cow::Owned).collect();
        assert_eq!(batched.intern_all(owned), expected);
        assert_eq!(batched.symbol_count(), serial.symbol_count());
        for i in 0..70_000 {
            assert_eq!(batched.intern_owned(name(i)), serial.intern_owned(name(i)));
        }
    }
}
