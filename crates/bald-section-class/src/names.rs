//! Cheap name facts for section-set collection.

#[inline]
pub fn identifier_prefix(byte: &u8) -> bool {
    byte.is_ascii_alphabetic() || *byte == b'_'
}

/// Two recently admitted views into an immutable section-name table.
/// Identity includes the pointer and length. Equal bytes at other offsets
/// and evicted names may be admitted again; the final set still deduplicates.
#[derive(Default)]
pub struct NameSlices<'a>([Option<&'a [u8]>; 2]);

impl<'a> NameSlices<'a> {
    #[inline]
    pub fn push(&mut self, name: &'a [u8], output: &mut Vec<&'a [u8]>) {
        if self.0.iter().flatten().any(|old| std::ptr::eq(*old, name)) {
            return;
        }
        self.0 = [Some(name), self.0[0]];
        output.push(name);
    }
}

#[cfg(test)]
mod tests {
    use super::{NameSlices, identifier_prefix};
    use std::collections::HashSet;

    #[test]
    fn alternating_views_deduplicate_but_pointer_lengths_and_other_offsets_remain_distinct() {
        let bytes = b"abcabc";
        let (left, right) = (&bytes[..3], &bytes[3..]);
        let mut recent = NameSlices::default();
        let mut output = Vec::new();
        for _ in 0..1000 {
            recent.push(left, &mut output);
            recent.push(right, &mut output);
        }
        assert_eq!(output.len(), 2);
        recent.push(&bytes[..4], &mut output);
        assert_eq!(output.len(), 3);
        recent.push(left, &mut output); // Re-admit the evicted view, without losing a name.
        assert_eq!(output.len(), 4);
        assert_eq!(
            output.into_iter().collect::<HashSet<_>>(),
            [left, &bytes[..4]].into_iter().collect()
        );
    }

    #[test]
    fn every_prefix_keeps_the_complete_original_byte_set() {
        let names: Vec<_> = (0..17u8).map(|i| vec![i]).collect();
        let mut recent = NameSlices::default();
        let mut output = Vec::new();
        let (mut filtered, mut original) = (HashSet::new(), HashSet::new());
        let mut state = 0x5a78_1349u32;
        for _ in 0..100_000 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let name = names[state as usize % names.len()].as_slice();
            let before = output.len();
            recent.push(name, &mut output);
            for &added in &output[before..] {
                filtered.insert(added);
            }
            original.insert(name);
            assert_eq!(filtered, original);
        }
        for byte in 0..=u8::MAX {
            assert_eq!(
                identifier_prefix(&byte),
                byte.is_ascii_alphabetic() || byte == b'_'
            );
        }
    }
}
