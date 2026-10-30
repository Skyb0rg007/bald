//! Exact compression feature sets with bounded uniform-span suppression.
const BLOCK: usize = 256;

pub(super) fn collect(bytes: &[u8]) -> Vec<u32> {
    // There are len-3 full words and three byte features (or only byte
    // features for short inputs). Reserve both so the tail never reallocates.
    let mut values = Vec::with_capacity(bytes.len());
    let words = bytes.len().saturating_sub(3);
    for start in (0..words).step_by(BLOCK) {
        let end = (start + BLOCK).min(words);
        // Include the three bytes crossing into the following block. Every
        // original window starts in exactly one block, even at a run boundary.
        let span = &bytes[start..end + 3];
        let first = span[0];
        if uniform(span, first) {
            values.push(u32::from_le_bytes([first; 4]));
        } else {
            values.extend(
                span.windows(4)
                    .map(|w| u32::from_le_bytes(w.try_into().expect("four-byte window"))),
            );
        }
    }
    values.extend(bytes[words..].iter().map(|&byte| u32::from(byte)));
    values.sort_unstable();
    values.dedup();
    values
}

fn uniform(span: &[u8], byte: u8) -> bool {
    let (words, tail) = span.as_chunks::<8>();
    let expected = u64::from_ne_bytes([byte; 8]);
    words
        .iter()
        .all(|word| u64::from_ne_bytes(*word) == expected)
        && tail.iter().all(|&value| value == byte)
}

#[cfg(test)]
mod tests {
    use super::{BLOCK, collect};
    use std::collections::BTreeSet;

    fn oracle(bytes: &[u8]) -> Vec<u32> {
        let mut expected = BTreeSet::new();
        for word in bytes.windows(4) {
            expected.insert(u32::from_le_bytes(word.try_into().unwrap()));
        }
        for &byte in &bytes[bytes.len().saturating_sub(3)..] {
            expected.insert(u32::from(byte));
        }
        expected.into_iter().collect()
    }

    #[test]
    fn all_short_lengths_uniform_values_and_periods_match_the_feature_set() {
        for len in 0..=2 * BLOCK + 8 {
            for period in [1, 2, 3, 4, 7, 31, 257] {
                let bytes: Vec<_> = (0..len).map(|i| (i % period) as u8).collect();
                assert_eq!(collect(&bytes), oracle(&bytes), "len={len} period={period}");
            }
            for byte in [1, 127, 255] {
                let bytes = vec![byte; len];
                assert_eq!(collect(&bytes), oracle(&bytes), "len={len} byte={byte}");
            }
        }
    }

    #[test]
    fn uniform_spans_keep_every_boundary_word_and_trailing_byte_feature() {
        for boundary in BLOCK - 4..=BLOCK + 4 {
            let mut bytes = vec![0; boundary];
            bytes.extend([0x12, 0x34, 0x56, 0x78]);
            bytes.extend(std::iter::repeat_n(255, 2 * BLOCK + 3));
            bytes.extend([1, 2, 3]);
            assert_eq!(collect(&bytes), oracle(&bytes), "boundary={boundary}");
        }
        let mut bytes = vec![17; 64 << 10];
        bytes[123..131].copy_from_slice(b"abacaba!");
        bytes[32767..32771].copy_from_slice(&[0, 1, 2, 3]);
        assert_eq!(collect(&bytes), oracle(&bytes));
    }

    #[test]
    fn one_changed_byte_at_every_word_and_tail_position_keeps_the_feature_set() {
        for len in [4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257, 258, 259] {
            for changed in 0..len {
                let mut bytes = vec![17; len];
                bytes[changed] = 0xa5;
                assert_eq!(
                    collect(&bytes),
                    oracle(&bytes),
                    "len={len} changed={changed}"
                );
            }
        }
    }

    #[test]
    fn varied_inputs_and_mixed_runs_match_the_feature_set() {
        let mut state = 0x7283_19a5u32;
        let mut bytes = vec![0; 64 << 10];
        for byte in &mut bytes {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        assert_eq!(collect(&bytes), oracle(&bytes));
        for start in (17..bytes.len() - 4096).step_by(8191) {
            bytes[start..start + 4096].fill((start % 256) as u8);
        }
        assert_eq!(collect(&bytes), oracle(&bytes));
    }
}
