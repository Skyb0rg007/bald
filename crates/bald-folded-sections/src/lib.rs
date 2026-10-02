//! The input sections ICF folded away, as one bit per input section.
//!
//! Address assignment used to collect them into a hash set, twice for a
//! symbol-table layout and once more for each thunk planning layout: on
//! Chrome release, with a million folds, each set took 4 ms on one thread.

use bald_input_types::{InputSectionId, SectionFold};

#[derive(Clone, Default)]
pub struct FoldedSections {
    /// Each file's first bit, then the total.
    starts: Vec<usize>,
    bits: Vec<u64>,
    any: bool,
}

impl FoldedSections {
    /// The removed sections of `folds`, where `sections` yields each file's
    /// section count in file order.
    pub fn new(folds: &[SectionFold], sections: impl IntoIterator<Item = usize>) -> Self {
        if folds.is_empty() {
            return Self::default();
        }
        let mut starts = Vec::new();
        let mut total = 0;
        for count in sections {
            starts.push(total);
            total += count;
        }
        starts.push(total);
        let mut set = Self {
            starts,
            bits: vec![0; total.div_ceil(64)],
            any: false,
        };
        for fold in folds {
            if let Some(bit) = set.bit(fold.removed()) {
                set.bits[bit / 64] |= 1 << (bit % 64);
                set.any = true;
            }
        }
        set
    }

    fn bit(&self, id: InputSectionId) -> Option<usize> {
        let file = id.file().index();
        let (&start, &end) = self.starts.get(file).zip(self.starts.get(file + 1))?;
        let bit = start + id.section().index();
        (bit < end).then_some(bit)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.any
    }

    #[inline]
    pub fn contains(&self, id: &InputSectionId) -> bool {
        self.any
            && self
                .bit(*id)
                .is_some_and(|bit| self.bits[bit / 64] & (1 << (bit % 64)) != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::FoldedSections;
    use bald_input_types::{InputSectionId, SectionFold};

    #[test]
    fn membership_matches_the_removed_sections() {
        let id = InputSectionId::from_u32;
        let folds = [
            SectionFold::new(id(0, 3), id(0, 1)),
            SectionFold::new(id(2, 0), id(0, 1)),
            SectionFold::new(id(2, 69), id(1, 1)),
        ];
        let set = FoldedSections::new(&folds, [4, 2, 70]);
        assert!(!set.is_empty());
        for file in 0..4 {
            for section in 0..80 {
                let expected = matches!((file, section), (0, 3) | (2, 0) | (2, 69));
                assert_eq!(
                    set.contains(&id(file, section)),
                    expected,
                    "{file}:{section}"
                );
            }
        }
        let empty = FoldedSections::new(&[], [4]);
        assert!(empty.is_empty() && !empty.contains(&id(0, 3)));
    }
}
