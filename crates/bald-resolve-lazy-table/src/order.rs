//! GNU ld's archive scan order, which decides which of several providers a
//! reference extracts.

use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

/// Each input's `Origin::rank` and the first input of its archive.
pub struct ScanOrder {
    rank: Vec<u32>,
    /// A member's references find its own archive's members first, wherever
    /// they sit in it: GNU ld rescans an archive until it extracts nothing.
    start: Vec<u32>,
}

impl ScanOrder {
    pub fn new<'link, T: ExtractionInput<'link>>(files: &[T]) -> Self {
        let mut rank: Vec<u32> = files.iter().map(T::rank).collect();
        if rank.iter().all(|&rank| rank == 0) {
            // Nothing ranked the inputs: each stands at its own position.
            for (index, rank) in rank.iter_mut().enumerate() {
                *rank = 2 * index as u32 + 2;
            }
        } else {
            derive_unknown_ranks(&mut rank);
        }
        let mut start = Vec::with_capacity(files.len());
        let mut previous: Option<(&str, u32)> = None;
        for (index, file) in files.iter().enumerate() {
            let archive = match file.extraction_view() {
                ExtractionView::Summary {
                    name, lazy: true, ..
                } => name
                    .get(..file.archive_name_len() as usize)
                    .filter(|archive| !archive.is_empty()),
                _ => None,
            };
            let archive = archive.map(|archive| (archive, rank[index]));
            match (archive, previous) {
                (Some(this), Some(last)) if this == last => start.push(start[index - 1]),
                _ => start.push(index as u32),
            }
            previous = archive;
        }
        Self { rank, start }
    }

    /// Whether GNU ld has passed `provider`'s archive for good when it reads
    /// `referrer`, so that only lld would extract it for that reference.
    #[inline]
    pub fn backward(&self, provider: usize, referrer: usize) -> bool {
        self.rank[provider] < self.rank[referrer]
    }

    /// Where `input` comes in GNU ld's scan for a reference from `referrer`:
    /// first `referrer`'s own archive and what follows it in its group, then
    /// the rest of the group, then later inputs. What it has passed for good
    /// comes last, where only lld looks.
    #[inline]
    pub fn key(&self, input: usize, referrer: usize) -> (u8, usize) {
        let (rank, from) = (self.rank[input], self.rank[referrer]);
        let class = if rank == from {
            if input >= referrer || self.start[input] == self.start[referrer] {
                0
            } else {
                1
            }
        } else if rank > from {
            2
        } else {
            3
        };
        (class, input)
    }

    /// The first input of `input`'s archive.
    #[inline]
    pub fn archive_start(&self, input: usize) -> usize {
        self.start[input] as usize
    }
}

/// Rank the inputs expansion could not (shared libraries, LTO objects)
/// after their neighbours: within a group when both neighbours share its
/// rank, otherwise between them.
fn derive_unknown_ranks(rank: &mut [u32]) {
    let mut next = vec![None; rank.len()];
    let mut known = None;
    for index in (0..rank.len()).rev() {
        next[index] = known;
        if rank[index] != 0 {
            known = Some(rank[index]);
        }
    }
    let mut previous = None;
    for (index, rank) in rank.iter_mut().enumerate() {
        if *rank != 0 {
            previous = Some(*rank);
        } else if previous.is_some() && previous == next[index] {
            *rank = previous.unwrap_or_default();
        } else {
            *rank = previous.unwrap_or_default() + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_ranks_join_their_group_or_fall_between_inputs() {
        let mut rank = [0, 2, 0, 4, 0, 4, 0];
        derive_unknown_ranks(&mut rank);
        assert_eq!(rank, [1, 2, 3, 4, 4, 4, 5]);
    }
}
