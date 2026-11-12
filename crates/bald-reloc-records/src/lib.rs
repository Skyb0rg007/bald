//! Checked compact decoded records; full ELF RELA remains the semantic view.
pub mod iter;

use bald_elf_abi::Rela;

/// Exact for representable fields. Other valid records use full RELA storage.
/// Twelve bytes: the type takes the low 12 bits of `info` (AArch64's largest,
/// IRELATIVE, is 1032) and the symbol index the high 20.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CompactRela {
    offset: u32,
    addend: i32,
    info: u32,
}

const KIND_BITS: u32 = 12;
const _: [(); 12] = [(); std::mem::size_of::<CompactRela>()];
const _: [(); 4] = [(); std::mem::align_of::<CompactRela>()];

impl CompactRela {
    #[inline(always)]
    pub fn encode(record: Rela) -> Option<Self> {
        let kind = record.r_info as u32;
        let symbol = (record.r_info >> 32) as u32;
        if kind >> KIND_BITS != 0 || symbol >> (32 - KIND_BITS) != 0 {
            return None;
        }
        Some(Self {
            offset: u32::try_from(record.r_offset).ok()?,
            addend: i32::try_from(record.r_addend).ok()?,
            info: symbol << KIND_BITS | kind,
        })
    }

    #[inline(always)]
    pub fn decode(self) -> Rela {
        Rela {
            r_offset: u64::from(self.offset),
            r_info: (u64::from(self.info >> KIND_BITS) << 32) | u64::from(self.info & ((1 << KIND_BITS) - 1)),
            r_addend: i64::from(self.addend),
        }
    }
}

/// Borrowed native records or compact decoded CREL. Iteration yields full values.
#[derive(Clone, Copy)]
pub enum Relocations<'a> {
    Full(&'a [Rela]),
    Compact(&'a [CompactRela]),
}

impl<'a> Relocations<'a> {
    #[inline]
    pub fn len(self) -> usize {
        match self {
            Self::Full(rows) => rows.len(),
            Self::Compact(rows) => rows.len(),
        }
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_compact(self) -> bool {
        matches!(self, Self::Compact(_))
    }

    #[inline]
    pub fn get(self, index: usize) -> Option<Rela> {
        match self {
            Self::Full(rows) => rows.get(index).copied(),
            Self::Compact(rows) => rows.get(index).map(|row| row.decode()),
        }
    }

    #[inline]
    pub fn at(self, index: usize) -> Rela {
        self.get(index).expect("relocation index out of bounds")
    }

    /// Preserve the borrowed representation for ordered input. Only shuffled
    /// tables need allocation; stable sorting keeps same-offset RELAX pairs.
    #[inline]
    pub fn in_offset_order<'s>(self, scratch: &'s mut Vec<Rela>) -> Relocations<'s>
    where
        'a: 's,
    {
        let ordered = match self {
            Self::Full(rows) => rows.is_sorted_by_key(|row| row.r_offset),
            Self::Compact(rows) => rows.is_sorted_by_key(|row| row.offset),
        };
        if ordered {
            return self;
        }
        self.sorted(scratch)
    }

    #[cold]
    #[inline(never)]
    fn sorted<'s>(self, scratch: &'s mut Vec<Rela>) -> Relocations<'s>
    where
        'a: 's,
    {
        scratch.extend(self);
        scratch.sort_by_key(|record| record.r_offset);
        Relocations::Full(scratch)
    }

    /// Borrow native RELA directly; decode compact records into `scratch`.
    /// The returned reference cannot outlive either the input or scratch borrow.
    /// ```compile_fail,E0499
    /// use bald_elf_abi::Rela;
    /// use bald_reloc_records::Relocations;
    /// use std::mem::MaybeUninit;
    /// let rows = [Rela { r_offset: 1, r_info: 0, r_addend: 0 }];
    /// let records = Relocations::Full(&rows);
    /// let mut scratch = MaybeUninit::uninit();
    /// let first = records.at_with_scratch(0, &mut scratch);
    /// let second = records.at_with_scratch(0, &mut scratch);
    /// std::hint::black_box((first, second));
    /// ```
    #[inline(always)]
    pub fn at_with_scratch<'scratch>(
        self,
        index: usize,
        scratch: &'scratch mut std::mem::MaybeUninit<Rela>,
    ) -> &'scratch Rela
    where
        'a: 'scratch,
    {
        match self {
            Self::Full(rows) => rows.get(index).expect("relocation index out of bounds"),
            Self::Compact(rows) => scratch.write(rows.get(index).expect("relocation index out of bounds").decode()),
        }
    }

    #[inline]
    pub fn get_range<R>(self, range: R) -> Option<Self>
    where
        R: std::slice::SliceIndex<[Rela], Output = [Rela]>
            + std::slice::SliceIndex<[CompactRela], Output = [CompactRela]>,
    {
        match self {
            Self::Full(rows) => rows.get(range).map(Self::Full),
            Self::Compact(rows) => rows.get(range).map(Self::Compact),
        }
    }

    #[inline]
    pub fn slice<R>(self, range: R) -> Self
    where
        R: std::slice::SliceIndex<[Rela], Output = [Rela]>
            + std::slice::SliceIndex<[CompactRela], Output = [CompactRela]>,
    {
        self.get_range(range).expect("relocation range out of bounds")
    }

    #[inline]
    pub fn iter(self) -> iter::Iter<'a> {
        match self {
            Self::Full(rows) => iter::Iter::Full(rows.iter()),
            Self::Compact(rows) => iter::Iter::Compact(rows.iter()),
        }
    }

    #[inline]
    pub fn partition_point(self, mut predicate: impl FnMut(&Rela) -> bool) -> usize {
        match self {
            Self::Full(rows) => rows.partition_point(predicate),
            Self::Compact(rows) => rows.partition_point(|row| predicate(&row.decode())),
        }
    }

    pub fn binary_search_by_key<K: Ord>(self, key: &K, mut f: impl FnMut(&Rela) -> K) -> Result<usize, usize> {
        match self {
            Self::Full(rows) => rows.binary_search_by_key(key, f),
            Self::Compact(rows) => rows.binary_search_by_key(key, |row| f(&row.decode())),
        }
    }

    pub fn to_vec(self) -> Vec<Rela> {
        match self {
            Self::Full(rows) => rows.to_vec(),
            Self::Compact(rows) => rows.iter().map(|row| row.decode()).collect(),
        }
    }

    pub fn split_at(self, mid: usize) -> (Self, Self) {
        (self.slice(..mid), self.slice(mid..))
    }

    pub fn first(self) -> Option<Rela> {
        self.get(0)
    }
    pub fn last(self) -> Option<Rela> {
        self.len().checked_sub(1).and_then(|i| self.get(i))
    }
    pub fn split_first(self) -> Option<(Rela, Self)> {
        Some((self.first()?, self.slice(1..)))
    }

    pub fn is_sorted_by_key<K: Ord>(self, mut key: impl FnMut(&Rela) -> K) -> bool {
        self.iter().is_sorted_by_key(|row| key(&row))
    }

    pub fn storage_bytes(self) -> usize {
        self.len() * if self.is_compact() { 16 } else { 24 }
    }
}

impl<'a> IntoIterator for Relocations<'a> {
    type Item = Rela;
    type IntoIter = iter::Iter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &Relocations<'a> {
    type Item = Rela;
    type IntoIter = iter::Iter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests;

impl Default for Relocations<'_> {
    fn default() -> Self {
        Self::Full(&[])
    }
}
