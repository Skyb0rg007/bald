use bald_elf_abi::Rela;

use crate::CompactRela;

#[derive(Clone)]
pub enum Iter<'a> {
    Full(std::slice::Iter<'a, Rela>),
    Compact(std::slice::Iter<'a, CompactRela>),
}

impl Iterator for Iter<'_> {
    type Item = Rela;

    #[inline(always)]
    fn next(&mut self) -> Option<Rela> {
        match self {
            Self::Full(rows) => rows.next().copied(),
            Self::Compact(rows) => rows.next().map(|row| row.decode()),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.len();
        (len, Some(len))
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<Rela> {
        match self {
            Self::Full(rows) => rows.nth(n).copied(),
            Self::Compact(rows) => rows.nth(n).map(|row| row.decode()),
        }
    }

    fn count(self) -> usize {
        self.len()
    }

    fn last(self) -> Option<Rela> {
        match self {
            Self::Full(rows) => rows.last().copied(),
            Self::Compact(rows) => rows.last().map(|row| row.decode()),
        }
    }

    #[inline]
    fn fold<B, F>(self, init: B, f: F) -> B
    where
        F: FnMut(B, Rela) -> B,
    {
        match self {
            Self::Full(rows) => rows.copied().fold(init, f),
            Self::Compact(rows) => rows.map(|row| row.decode()).fold(init, f),
        }
    }
}

impl DoubleEndedIterator for Iter<'_> {
    #[inline(always)]
    fn next_back(&mut self) -> Option<Rela> {
        match self {
            Self::Full(rows) => rows.next_back().copied(),
            Self::Compact(rows) => rows.next_back().map(|row| row.decode()),
        }
    }

    #[inline]
    fn nth_back(&mut self, n: usize) -> Option<Rela> {
        match self {
            Self::Full(rows) => rows.nth_back(n).copied(),
            Self::Compact(rows) => rows.nth_back(n).map(|row| row.decode()),
        }
    }
}

impl ExactSizeIterator for Iter<'_> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Full(rows) => rows.len(),
            Self::Compact(rows) => rows.len(),
        }
    }
}

impl std::iter::FusedIterator for Iter<'_> {}
