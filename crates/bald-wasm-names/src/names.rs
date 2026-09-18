//! Symbol spelling is interned once; extraction carries dense IDs.
use bald_name_table::NameEntry;
use hashbrown::HashTable;
use std::borrow::Cow;

#[derive(Clone)]
struct Entry {
    id: usize,
    hash: u64,
}
impl<'input> NameEntry<Vec<Cow<'input, str>>> for Entry {
    type Id = usize;
    fn name<'a>(&'a self, storage: &'a Vec<Cow<'input, str>>) -> &'a [u8] {
        storage[self.id].as_bytes()
    }
    fn hash(&self, _: &Vec<Cow<'input, str>>) -> u64 {
        self.hash
    }
    fn id(&self) -> usize {
        self.id
    }
}

#[derive(Clone)]
enum Tables {
    Single(HashTable<Entry>),
    Sharded(Box<[HashTable<Entry>]>),
}
impl Default for Tables {
    fn default() -> Self {
        Self::Single(HashTable::new())
    }
}
impl Tables {
    fn for_hash(&mut self, hash: u64) -> &mut HashTable<Entry> {
        match self {
            Self::Single(table) => table,
            Self::Sharded(tables) => {
                let shard = (hash >> 32) as usize & (tables.len() - 1);
                &mut tables[shard]
            }
        }
    }
    fn reserve(&mut self, additional: usize) {
        match self {
            Self::Single(table) => table.reserve(additional, |entry| entry.hash),
            Self::Sharded(tables) => {
                let additional = additional.div_ceil(tables.len());
                for table in tables {
                    table.reserve(additional, |entry| entry.hash);
                }
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct Names<'input> {
    table: Tables,
    values: Vec<Cow<'input, str>>,
}
impl<'input> Names<'input> {
    /// Build archive-provider names in independent permanent shards. Canonical
    /// IDs still follow the first input occurrence, exactly like serial intern.
    pub fn parallel_inputs(
        inputs: impl IntoIterator<Item = &'input str>,
        capacity: usize,
        pool: &rayon::ThreadPool,
    ) -> (Self, Vec<usize>) {
        use rayon::prelude::*;
        let count = pool.current_num_threads().next_power_of_two().clamp(2, 64);
        let mut values: Vec<Cow<'input, str>> = Vec::with_capacity(capacity);
        values.extend(inputs.into_iter().map(Cow::Borrowed));
        let batches: Vec<_> = pool.install(|| {
            values
                .par_chunks(8192)
                .enumerate()
                .map(|(chunk, names)| {
                    let mut buckets: Vec<Vec<(u64, usize)>> = (0..count)
                        .map(|_| Vec::with_capacity(names.len().div_ceil(count) + 16))
                        .collect();
                    for (offset, name) in names.iter().enumerate() {
                        let hash = bald_name_table::hash_bytes(name.as_bytes());
                        buckets[(hash >> 32) as usize & (count - 1)]
                            .push((hash, chunk * 8192 + offset));
                    }
                    buckets
                })
                .collect()
        });
        let mut columns: Vec<Vec<Vec<(u64, usize)>>> = (0..count)
            .map(|_| Vec::with_capacity(batches.len()))
            .collect();
        for batch in batches {
            for (column, bucket) in columns.iter_mut().zip(batch) {
                column.push(bucket);
            }
        }
        let built: Vec<_> = pool.install(|| {
            columns
                .into_par_iter()
                .map(|column| {
                    let size = column.iter().map(Vec::len).sum();
                    let mut table: HashTable<Entry> = HashTable::with_capacity(size);
                    // Unique spellings already have their final input IDs.
                    // Retain only exceptions instead of one mapping per name.
                    let mut mappings = Vec::new();
                    for (hash, index) in column.into_iter().flatten() {
                        if let Some(entry) =
                            table.find(hash, |entry| values[entry.id] == values[index])
                        {
                            mappings.push((index, entry.id));
                        } else {
                            table
                                .insert_unique(hash, Entry { id: index, hash }, |entry| entry.hash);
                        }
                    }
                    (table, mappings)
                })
                .collect()
        });
        let mut aliases: Vec<_> = (0..values.len()).collect();
        let mut unique = true;
        let mut tables = Vec::with_capacity(count);
        for (table, mappings) in built {
            unique &= mappings.is_empty();
            for (index, canonical) in mappings {
                aliases[index] = canonical;
            }
            tables.push(table);
        }
        if unique {
            // No alias changed an input position. Table IDs are already dense
            // and final, so no compaction or additional worker join is needed.
            return (
                Self {
                    table: Tables::Sharded(tables.into_boxed_slice()),
                    values,
                },
                aliases,
            );
        }
        let mut index = 0;
        let mut next = 0;
        values.retain(|_| {
            let canonical = aliases[index];
            debug_assert!(canonical <= index);
            let first = canonical == index;
            aliases[index] = if first {
                let id = next;
                next += 1;
                id
            } else {
                aliases[canonical]
            };
            index += 1;
            first
        });
        pool.install(|| {
            tables.par_iter_mut().for_each(|table| {
                for entry in table.iter_mut() {
                    entry.id = aliases[entry.id];
                }
            })
        });
        (
            Self {
                table: Tables::Sharded(tables.into_boxed_slice()),
                values,
            },
            aliases,
        )
    }

    pub fn reserve(&mut self, additional: usize) {
        self.table.reserve(additional);
        self.values.reserve(additional);
    }
    pub fn symbol_count(&self) -> usize {
        self.values.len()
    }
    pub fn find(&self, name: &str) -> Option<usize> {
        let hash = bald_name_table::hash_bytes(name.as_bytes());
        let table = match &self.table {
            Tables::Single(table) => table,
            Tables::Sharded(tables) => &tables[(hash >> 32) as usize & (tables.len() - 1)],
        };
        table
            .find(hash, |entry| self.values[entry.id] == name)
            .map(|entry| entry.id)
    }
    pub fn intern(&mut self, name: &str) -> usize {
        self.intern_with(name, || Cow::Owned(name.to_owned()))
    }
    /// Native archive spellings borrow retained input bytes, not member state.
    /// Temporary wrapping names and compiler-owned bitcode metadata use intern.
    pub fn intern_input(&mut self, name: &'input str) -> usize {
        self.intern_with(name, || Cow::Borrowed(name))
    }
    fn intern_with(&mut self, name: &str, store: impl FnOnce() -> Cow<'input, str>) -> usize {
        let hash = bald_name_table::hash_bytes(name.as_bytes());
        bald_name_table::intern(
            self.table.for_hash(hash),
            &mut self.values,
            hash,
            name,
            |values, _, _| {
                let id = values.len();
                values.push(store());
                Some(Entry { id, hash })
            },
        )
        .expect("usize symbol IDs cannot be exhausted before allocation")
    }
    pub fn get(&self, id: usize) -> &str {
        &self.values[id]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_provider_ids_match_serial_across_duplicates_and_growth() {
        let input: Vec<_> = (0..40000)
            .map(|i| match i % 5 {
                0 => format!("duplicate-{}", i % 41),
                1 => String::new(),
                2 => format!("\0λ-{}", i % 13001),
                _ => format!("unique-{i}"),
            })
            .collect();
        let refs: Vec<_> = input.iter().map(String::as_str).collect();
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let mut serial = Names::default();
            let expected: Vec<_> = refs.iter().map(|name| serial.intern_input(name)).collect();
            let (mut parallel, actual) =
                Names::parallel_inputs(refs.iter().copied(), refs.len(), &pool);
            assert_eq!(actual, expected);
            assert_eq!(parallel.symbol_count(), serial.symbol_count());
            parallel.reserve(5000);
            for (name, id) in refs.iter().zip(expected) {
                assert_eq!(parallel.get(id), *name);
                assert_eq!(parallel.intern_input(name), id);
                assert_eq!(parallel.find(name), Some(id));
                assert_eq!(serial.find(name), Some(id));
            }
            assert_eq!(parallel.find("missing"), None);
            for i in 0..5000 {
                let name = format!("later-owned-{i}");
                assert_eq!(parallel.intern(&name), serial.intern(&name));
            }
        }
    }

    #[test]
    fn unique_parallel_providers_keep_dense_ids_and_later_growth() {
        let input: Vec<_> = (0..70000).map(|i| format!("unique-{i}-λ")).collect();
        for threads in [2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let (mut names, ids) =
                Names::parallel_inputs(input.iter().map(String::as_str), input.len(), &pool);
            assert_eq!(ids, (0..input.len()).collect::<Vec<_>>());
            assert_eq!(names.symbol_count(), input.len());
            for (id, name) in input.iter().enumerate() {
                assert_eq!(names.find(name), Some(id));
                assert_eq!(names.intern(name), id);
            }
            assert_eq!(names.intern("later"), input.len());
            assert_eq!(names.find("later"), Some(input.len()));
        }
    }

    #[test]
    fn retained_input_and_temporary_names_keep_identity_through_growth() {
        let inputs: Vec<_> = (0..512).map(|i| format!("input-{i}-☃")).collect();
        let mut names = Names::default();
        for input in &inputs {
            let id = names.intern_input(input);
            assert_eq!(names.intern(input), id);
            assert!(matches!(names.values[id], Cow::Borrowed(_)));
            assert_eq!(names.get(id).as_ptr(), input.as_ptr());
        }
        names.reserve(2048);
        for (i, input) in inputs.iter().enumerate() {
            let mut temporary = format!("temporary-{i}");
            let id = names.intern(&temporary);
            assert!(matches!(names.values[id], Cow::Owned(_)));
            temporary.clear();
            assert_eq!(names.get(id), format!("temporary-{i}"));
            assert_eq!(names.intern_input(input), i);
            assert_eq!(names.get(i).as_ptr(), input.as_ptr());
        }
    }
}
