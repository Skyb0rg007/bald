//! Validated name maps use direct indices when their encoded entries are dense.
use bald_ragged_table::RaggedTable;
use hashbrown::HashMap;

pub enum DebugNames<'a> {
    Sparse(HashMap<(u8, u32), &'a str>),
    Ordered(Vec<((u8, u32), &'a str)>),
    Dense(RaggedTable<Option<&'a str>>),
}

impl Default for DebugNames<'_> {
    fn default() -> Self {
        Self::Sparse(HashMap::new())
    }
}

impl<'a> DebugNames<'a> {
    // Capacity comes from the encoded count bounded by available input bytes.
    // Large, increasing name lists can be checked without hashing each entry.
    pub fn reserve(&mut self, additional: usize) {
        if matches!(self, Self::Sparse(map) if map.is_empty()) && additional >= 4096 {
            *self = Self::Ordered(Vec::with_capacity(additional));
            return;
        }
        match self {
            Self::Sparse(map) => map.reserve(additional),
            Self::Ordered(entries) => entries.reserve(additional),
            Self::Dense(_) => unreachable!("name map already finalized"),
        }
    }
    pub fn insert(&mut self, key: (u8, u32), name: &'a str) -> Option<&'a str> {
        if let Self::Ordered(entries) = self {
            if entries.last().is_none_or(|&(last, _)| last < key) {
                entries.push((key, name));
                return None;
            }
            // Arbitrary subsection/index order remains valid. Falling back also
            // detects duplicates anywhere in the previously ordered prefix.
            self.make_sparse(1);
        }
        match self {
            Self::Sparse(map) => map.insert(key, name),
            Self::Ordered(_) | Self::Dense(_) => unreachable!("name map already finalized"),
        }
    }
    fn make_sparse(&mut self, additional: usize) {
        if !matches!(self, Self::Ordered(_)) {
            return;
        }
        let Self::Ordered(entries) = std::mem::take(self) else {
            unreachable!()
        };
        let mut map = HashMap::with_capacity(entries.len() + additional);
        map.extend(entries);
        *self = Self::Sparse(map);
    }
    pub fn keys(&self) -> impl Iterator<Item = &(u8, u32)> {
        let (map, entries) = match self {
            Self::Sparse(map) => (Some(map), &[][..]),
            Self::Ordered(entries) => (None, entries.as_slice()),
            Self::Dense(_) => unreachable!("name map already finalized"),
        };
        map.into_iter()
            .flat_map(|map| map.keys())
            .chain(entries.iter().map(|(key, _)| key))
    }
    fn dense_lengths(&self) -> Option<[usize; 10]> {
        let count = match self {
            Self::Sparse(map) => map.len(),
            Self::Ordered(entries) => entries.len(),
            Self::Dense(_) => return None,
        };
        if count < 4096 {
            return None;
        }
        let mut lengths = [0usize; 10];
        for &(kind, index) in self.keys() {
            let length = lengths.get_mut(kind as usize)?;
            *length = (*length).max((index as usize).checked_add(1)?);
        }
        // A sparse or adversarial index must never price an unbounded table.
        let slots = lengths
            .iter()
            .try_fold(0usize, |sum, n| sum.checked_add(*n))?;
        (slots <= count.saturating_mul(2)).then_some(lengths)
    }
    pub fn compact(&mut self) {
        let Some(lengths) = self.dense_lengths() else {
            self.make_sparse(0);
            return;
        };
        let mut table = RaggedTable::filled(lengths, None);
        match std::mem::take(self) {
            Self::Sparse(map) => {
                for ((kind, index), name) in map {
                    table[kind as usize][index as usize] = Some(name);
                }
            }
            Self::Ordered(entries) => {
                for ((kind, index), name) in entries {
                    table[kind as usize][index as usize] = Some(name);
                }
            }
            Self::Dense(_) => unreachable!(),
        }
        *self = Self::Dense(table);
    }
    #[inline]
    pub fn get(&self, &(kind, index): &(u8, u32)) -> Option<&&'a str> {
        match self {
            Self::Sparse(map) => map.get(&(kind, index)),
            Self::Ordered(_) => unreachable!("name map not finalized"),
            Self::Dense(table) => table.get(kind as usize)?.get(index as usize)?.as_ref(),
        }
    }
}

impl<'a> std::ops::Index<&(u8, u32)> for DebugNames<'a> {
    type Output = &'a str;
    fn index(&self, key: &(u8, u32)) -> &&'a str {
        self.get(key).expect("missing debug name")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dense_names_preserve_holes_kinds_and_borrowed_bytes() {
        let names: Vec<_> = (0..5000).map(|n| format!("name-{n}-☃")).collect();
        let mut map = DebugNames::default();
        map.reserve(5000);
        for (index, name) in names.iter().enumerate() {
            assert!(map.insert((1, index as u32 * 2), name).is_none());
        }
        assert_eq!(map.insert((7, 0), "global"), None);
        assert!(matches!(map, DebugNames::Ordered(_)));
        map.compact();
        assert!(matches!(map, DebugNames::Dense(_)));
        for (index, name) in names.iter().enumerate() {
            let actual = map.get(&(1, index as u32 * 2)).unwrap();
            assert_eq!(*actual, name);
            assert_eq!(actual.as_ptr(), name.as_ptr());
            assert!(map.get(&(1, index as u32 * 2 + 1)).is_none());
        }
        assert_eq!(map.get(&(7, 0)), Some(&"global"));
        assert!(map.get(&(255, u32::MAX)).is_none());
    }
    #[test]
    fn sparse_names_do_not_allocate_from_large_indices() {
        let mut map = DebugNames::default();
        for index in 0..5000 {
            map.insert((1, index), "function");
        }
        map.insert((9, u32::MAX), "sparse");
        map.compact();
        assert!(matches!(map, DebugNames::Sparse(_)));
        assert_eq!(map.get(&(9, u32::MAX)), Some(&"sparse"));
        let mut tiny = DebugNames::default();
        tiny.insert((1, 0), "tiny");
        tiny.compact();
        assert!(matches!(tiny, DebugNames::Sparse(_)));
    }
    #[test]
    fn unordered_names_fall_back_and_find_duplicates_in_the_prefix() {
        for key in [(1, 0), (1, 2499), (1, 4999)] {
            let mut map = DebugNames::default();
            map.reserve(5000);
            for index in 0..5000 {
                assert_eq!(map.insert((1, index), "old"), None);
            }
            assert_eq!(map.insert(key, "replacement"), Some("old"));
            assert!(matches!(map, DebugNames::Sparse(_)));
            map.compact();
            assert_eq!(map.get(&key), Some(&"replacement"));
        }
        let mut map = DebugNames::default();
        map.reserve(5000);
        for index in 0..5000 {
            map.insert((9, index), "data");
        }
        assert_eq!(map.insert((1, 0), "function"), None);
        map.compact();
        assert_eq!(map.get(&(9, 4999)), Some(&"data"));
        assert_eq!(map.get(&(1, 0)), Some(&"function"));
    }
    #[test]
    fn ordered_sparse_and_short_lists_finalize_without_dense_allocation() {
        let mut map = DebugNames::default();
        map.reserve(5000);
        for index in 0..5000 {
            map.insert((1, index), "function");
        }
        map.insert((9, u32::MAX), "sparse");
        map.compact();
        assert!(matches!(map, DebugNames::Sparse(_)));
        assert_eq!(map.get(&(9, u32::MAX)), Some(&"sparse"));
        let mut short = DebugNames::default();
        short.reserve(5000);
        short.insert((1, 0), "one");
        short.compact();
        assert!(matches!(short, DebugNames::Sparse(_)));
        assert_eq!(short.get(&(1, 0)), Some(&"one"));
    }
}
