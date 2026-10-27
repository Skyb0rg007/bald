//! Name lookup with either one table or independently populated hash buckets.
use bald_wasm_binary::Ref;
use bald_wasm_names::names::Names;
use hashbrown::hash_map::{Entry, RawEntryMut};
use hashbrown::{DefaultHashBuilder, HashMap};
use std::hash::BuildHasher;

#[derive(Clone)]
pub enum Definitions<'a> {
    Serial(HashMap<&'a str, Ref>),
    Sharded {
        hasher: DefaultHashBuilder,
        tables: Vec<HashMap<&'a str, Ref>>,
    },
    // Archive extraction already hashes every provider spelling. Keep that
    // table and attach selected definitions to its dense IDs. The slot key is
    // the first selected spelling, which can differ from an unselected provider.
    Interned {
        names: Names<'a>,
        slots: Vec<Option<(&'a str, Ref)>>,
    },
}

// Keep shard bits separate from the table's low bucket bits and high tag bits.
pub fn bucket(hash: u64, count: usize) -> usize {
    ((hash >> 32) as usize) & (count - 1)
}

impl<'a> Default for Definitions<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> Definitions<'a> {
    pub fn new() -> Self {
        Self::Serial(HashMap::new())
    }
    pub fn reserve(&mut self, count: usize) {
        match self {
            Self::Serial(table) => table.reserve(count),
            Self::Sharded { .. } => unreachable!("reserve before parallel construction"),
            Self::Interned { slots, .. } => slots.reserve(count),
        }
    }
    pub fn entry(&mut self, key: &'a str) -> Entry<'_, &'a str, Ref, DefaultHashBuilder> {
        // Ordered diagnostic selection starts with a serial table. Retain the
        // entry API for callers that subsequently modify a retained table.
        if matches!(self, Self::Interned { .. }) {
            *self = Self::Serial(self.iter().map(|(&key, &value)| (key, value)).collect());
        }
        match self {
            Self::Serial(table) => table.entry(key),
            Self::Sharded { hasher, tables } => {
                let index = bucket(hasher.hash_one(key), tables.len());
                tables[index].entry(key)
            }
            Self::Interned { .. } => unreachable!(),
        }
    }
    #[inline]
    pub fn get_key_value(&self, key: &str) -> Option<(&&'a str, &Ref)> {
        match self {
            Self::Serial(table) => table.get_key_value(key),
            Self::Sharded { hasher, tables } => {
                let hash = hasher.hash_one(key);
                tables[bucket(hash, tables.len())]
                    .raw_entry()
                    .from_key_hashed_nocheck(hash, key)
            }
            Self::Interned { names, slots } => slots
                .get(names.find(key)?)?
                .as_ref()
                .map(|(key, value)| (key, value)),
        }
    }
    #[inline]
    pub fn get(&self, key: &str) -> Option<&Ref> {
        self.get_key_value(key).map(|(_, value)| value)
    }
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    pub fn insert(&mut self, key: &'a str, value: Ref) -> Option<Ref> {
        match self {
            Self::Serial(table) => table.insert(key, value),
            Self::Sharded { hasher, tables } => {
                let hash = hasher.hash_one(key);
                let index = bucket(hash, tables.len());
                match tables[index]
                    .raw_entry_mut()
                    .from_key_hashed_nocheck(hash, key)
                {
                    RawEntryMut::Occupied(mut entry) => Some(entry.insert(value)),
                    RawEntryMut::Vacant(entry) => {
                        entry.insert_hashed_nocheck(hash, key, value);
                        None
                    }
                }
            }
            Self::Interned { names, slots } => {
                let id = names.intern_input(key);
                if slots.len() <= id {
                    slots.resize(id + 1, None);
                }
                match &mut slots[id] {
                    Some((_, previous)) => Some(std::mem::replace(previous, value)),
                    slot @ None => {
                        *slot = Some((key, value));
                        None
                    }
                }
            }
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<Ref> {
        match self {
            Self::Serial(table) => table.remove(key),
            Self::Sharded { hasher, tables } => {
                let hash = hasher.hash_one(key);
                let index = bucket(hash, tables.len());
                match tables[index]
                    .raw_entry_mut()
                    .from_key_hashed_nocheck(hash, key)
                {
                    RawEntryMut::Occupied(entry) => Some(entry.remove()),
                    RawEntryMut::Vacant(_) => None,
                }
            }
            Self::Interned { names, slots } => slots
                .get_mut(names.find(key)?)?
                .take()
                .map(|(_, value)| value),
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&&'a str, &Ref)> {
        let tables = match self {
            Self::Serial(table) => std::slice::from_ref(table),
            Self::Sharded { tables, .. } => tables.as_slice(),
            Self::Interned { .. } => &[],
        };
        let slots = match self {
            Self::Interned { slots, .. } => slots.as_slice(),
            Self::Serial(_) | Self::Sharded { .. } => &[],
        };
        tables.iter().flat_map(|table| table.iter()).chain(
            slots
                .iter()
                .filter_map(|slot| slot.as_ref().map(|(key, value)| (key, value))),
        )
    }
}

impl std::ops::Index<&str> for Definitions<'_> {
    type Output = Ref;
    fn index(&self, key: &str) -> &Ref {
        self.get(key).expect("missing definition")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_providers_preserve_selected_keys_and_later_mutations() {
        let provider = String::from("selected");
        let selected = String::from("selected");
        let replacement = String::from("selected");
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let (names, _) =
                Names::parallel_inputs(["unselected", provider.as_str(), "referenced"], 3, &pool);
            let mut defs = Definitions::Interned {
                names,
                slots: vec![],
            };
            assert!(!defs.contains_key("unselected"));
            assert!(!defs.contains_key("referenced"));
            assert_eq!(defs.insert(&selected, (1, 2)), None);
            assert_eq!(defs.insert(&replacement, (3, 4)), Some((1, 2)));
            assert_eq!(
                defs.get_key_value("selected").unwrap().0.as_ptr(),
                selected.as_ptr()
            );
            assert_eq!(defs.insert("later", (5, 6)), None);
            let mut copied = defs.clone();
            *copied.entry("later").or_insert((0, 0)) = (7, 8);
            assert_eq!(copied["later"], (7, 8));
            assert_eq!(defs["later"], (5, 6));
            assert_eq!(
                copied.get_key_value("selected").unwrap().0.as_ptr(),
                selected.as_ptr()
            );
            assert_eq!(defs.iter().count(), 2);
            assert_eq!(defs.remove("later"), Some((5, 6)));
            assert_eq!(defs.remove("later"), None);
            assert_eq!(defs.remove("unselected"), None);
            assert_eq!(defs.iter().count(), 1);
        }
        let mut serial = Definitions::new();
        serial.insert("a", (0, 1));
        assert_eq!(serial.remove("a"), Some((0, 1)));
        assert!(!serial.contains_key("a"));
    }
}
