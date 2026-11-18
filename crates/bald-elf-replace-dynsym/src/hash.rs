//! `.gnu.hash` with the bucket and filter sizes the full link chose.

use bald_elf_replace_elf::{u32_at, u64_at};

/// The GNU hash of a symbol name.
pub fn of(name: &[u8]) -> u32 {
    name.iter().fold(5381, |hash: u32, &byte| hash.wrapping_mul(33).wrapping_add(u32::from(byte)))
}

pub struct Shape {
    pub buckets: u32,
    /// The index of the first hashed symbol.
    pub first: u32,
    filter_words: u32,
    shift: u32,
}

impl Shape {
    pub fn read(table: &[u8]) -> Option<Self> {
        let shape = Self {
            buckets: u32_at(table, 0)?,
            first: u32_at(table, 4)?,
            filter_words: u32_at(table, 8)?,
            shift: u32_at(table, 12)?,
        };
        // The loader masks with the word count less one.
        let words = shape.filter_words as usize;
        u64_at(table, 16 + words.checked_mul(8)?.checked_sub(8)?)?;
        (shape.buckets != 0 && shape.filter_words.is_power_of_two() && shape.shift < 64).then_some(shape)
    }

    /// The table for symbols with `hashes`, in bucket order from `first`.
    pub fn build(&self, hashes: &[u32]) -> Vec<u8> {
        let mut filter = vec![0u64; self.filter_words as usize];
        let mut buckets = vec![0u32; self.buckets as usize];
        let mut chain = Vec::with_capacity(hashes.len());
        for (n, &hash) in hashes.iter().enumerate() {
            let word = (hash / 64) as usize & (filter.len() - 1);
            filter[word] |= 1 << (hash % 64) | 1 << ((hash >> self.shift) % 64);
            let bucket = (hash % self.buckets) as usize;
            if buckets[bucket] == 0 {
                buckets[bucket] = self.first + n as u32;
            }
            let last = hashes.get(n + 1).is_none_or(|next| (next % self.buckets) as usize != bucket);
            chain.push(hash & !1 | u32::from(last));
        }
        let mut table = Vec::with_capacity(16 + filter.len() * 8 + (buckets.len() + chain.len()) * 4);
        for word in [self.buckets, self.first, self.filter_words, self.shift] {
            table.extend_from_slice(&word.to_le_bytes());
        }
        table.extend(filter.iter().flat_map(|word| word.to_le_bytes()));
        table.extend(buckets.iter().chain(&chain).flat_map(|word| word.to_le_bytes()));
        table
    }
}

/// The first symbol the table hashes and, for each of the `count` symbols
/// from there on, its hash: what the table keeps of one is every bit but
/// the lowest, which its bucket tells, where the table has more than one.
pub fn stored(table: &[u8], count: usize) -> Option<(usize, Vec<u32>)> {
    let shape = Shape::read(table).filter(|shape| shape.buckets > 1)?;
    let (first, buckets) = (shape.first as usize, 16 + shape.filter_words as usize * 8);
    let chains = buckets + shape.buckets as usize * 4;
    let mut hashes = vec![0; count.checked_sub(first)?];
    let mut found = 0;
    for bucket in 0..shape.buckets {
        let mut at = u32_at(table, buckets + bucket as usize * 4)? as usize;
        while at != 0 {
            let chain = u32_at(table, chains + at.checked_sub(first)? * 4)?;
            let hash = [chain & !1, chain | 1].into_iter().find(|hash| hash % shape.buckets == bucket)?;
            *hashes.get_mut(at - first)? = hash;
            found += 1;
            at = if chain & 1 == 0 { at + 1 } else { 0 };
        }
    }
    (found == hashes.len()).then_some((first, hashes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rebuilt_table_finds_each_name_as_the_loader_does() {
        assert_eq!(of(b"printf"), 0x156b_2bb8);
        let names: Vec<String> = (0..40).map(|i| format!("name{i}")).collect();
        let shape = Shape { buckets: 7, first: 3, filter_words: 2, shift: 6 };
        let mut hashes: Vec<u32> = names.iter().map(|name| of(name.as_bytes())).collect();
        hashes.sort_by_key(|hash| hash % 7);
        let table = shape.build(&hashes);
        let read = Shape::read(&table).unwrap();
        assert_eq!((read.buckets, read.first, read.filter_words, read.shift), (7, 3, 2, 6));
        let word = |at: usize| u32_at(&table, at).unwrap();
        for &hash in &hashes {
            let filter = u64_at(&table, 16 + ((hash / 64) as usize & 1) * 8).unwrap();
            assert!(filter >> (hash % 64) & filter >> ((hash >> 6) % 64) & 1 == 1);
            let mut at = word(32 + (hash % 7) as usize * 4);
            assert!(at >= 3);
            loop {
                let chained = word(32 + 28 + (at as usize - 3) * 4);
                if chained | 1 == hash | 1 {
                    break;
                }
                assert_eq!(chained & 1, 0, "the chain ended before the name");
                at += 1;
            }
        }
    }

    #[test]
    fn a_name_is_found_by_the_table_or_told_absent() {
        // Three entries the table does not hash, then the names in bucket order.
        let tables = |names: &[String]| {
            let (mut symbols, mut strings) = (vec![0; 3 * bald_elf_replace_elf::SYMBOL_SIZE], vec![0]);
            for name in names {
                let symbol = bald_elf_replace_elf::Symbol { name: strings.len() as u32, ..Default::default() };
                symbols.extend(symbol.encode());
                strings.extend(name.as_bytes().iter().chain(&[0]));
            }
            let shape = Shape { buckets: 7, first: 3, filter_words: 2, shift: 6 };
            (shape.build(&names.iter().map(|name| of(name.as_bytes())).collect::<Vec<_>>()), symbols, strings)
        };
        let mut names: Vec<String> = (0..40).map(|i| format!("name{i}")).collect();
        names.sort_by_key(|name| of(name.as_bytes()) % 7);
        let (table, symbols, strings) = tables(&names);
        let find =
            |symbols: &[u8], name: &str| bald_elf_replace_elf::hashed(&table, symbols, &strings, name.as_bytes());
        for (n, name) in names.iter().enumerate() {
            assert_eq!(find(&symbols, name), Some(Some(3 + n)));
        }
        assert_eq!(find(&symbols, "name40"), Some(None));
        assert_eq!(find(&symbols, ""), Some(None));
        // One of a table that ends early is not told by it, nor is a name
        // the table has twice.
        assert_eq!(find(&symbols[..symbols.len() - 1], names.last().unwrap()), None);
        names.insert(5, names[5].clone());
        let (table, symbols, strings) = tables(&names);
        assert_eq!(bald_elf_replace_elf::hashed(&table, &symbols, &strings, names[5].as_bytes()), None);
        assert_eq!(bald_elf_replace_elf::hashed(&table, &symbols, &strings, names[4].as_bytes()), Some(Some(7)));
    }

    #[test]
    fn the_table_tells_each_names_hash() {
        let mut hashes: Vec<u32> = (0..40).map(|i| of(format!("name{i}").as_bytes())).collect();
        hashes.sort_by_key(|hash| hash % 7);
        let table = Shape { buckets: 7, first: 3, filter_words: 2, shift: 6 }.build(&hashes);
        assert_eq!(stored(&table, 43), Some((3, hashes.clone())));
        // Not of another count of symbols, nor with one bucket, whose
        // chain does not tell a hash's lowest bit.
        assert_eq!(stored(&table, 44), None);
        assert_eq!(stored(&Shape { buckets: 1, first: 3, filter_words: 2, shift: 6 }.build(&hashes), 43), None);
    }
}
