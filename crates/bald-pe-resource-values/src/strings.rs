//! GNU PE STRINGTABLE block merging.
#![forbid(clippy::pub_use)]
use bald_binary_read::read_u16_le as u16_at;

/// GNU STRINGTABLE leaves contain sixteen independent UTF-16 slots.
pub fn merge_strings(left: &[u8], right: &[u8]) -> Option<Vec<u8>> {
    let (mut a, mut b) = (0usize, 0usize);
    let mut merged = Vec::with_capacity(left.len().max(right.len()));
    for _ in 0..16 {
        let x = usize::from(u16_at(left, a)?);
        let y = usize::from(u16_at(right, b)?);
        let end_a = a.checked_add(2 + x * 2)?;
        let end_b = b.checked_add(2 + y * 2)?;
        let (first, second) = (left.get(a..end_a)?, right.get(b..end_b)?);
        if x != 0 && y != 0 && first != second {
            return None;
        }
        merged.extend_from_slice(if x != 0 { first } else { second });
        (a, b) = (end_a, end_b);
    }
    (a == left.len() && b == right.len()).then_some(merged)
}

/// GNU resource directory comparison: towlower on each UTF-16 code unit.
pub(crate) fn compare_names(a: &[u16], b: &[u16]) -> std::cmp::Ordering {
    let lower = |&unit: &u16| {
        char::from_u32(u32::from(unit)).and_then(|c| c.to_lowercase().next()).map_or(u32::from(unit), u32::from)
    };
    a.iter().map(lower).cmp(b.iter().map(lower))
}

#[cfg(test)]
mod tests {
    use super::merge_strings;
    fn block(slots: &[(usize, &[u16])]) -> Vec<u8> {
        let mut out = Vec::new();
        for slot in 0..16 {
            let text = slots.iter().find(|(i, _)| *i == slot).map_or(&[][..], |(_, s)| *s);
            out.extend_from_slice(&(text.len() as u16).to_le_bytes());
            for ch in text {
                out.extend_from_slice(&ch.to_le_bytes());
            }
        }
        out
    }
    #[test]
    fn identical_slots_merge_but_conflicts_and_truncation_fail() {
        let a = block(&[(0, &[65]), (15, &[0, 0xd800])]);
        let b = block(&[(0, &[65]), (7, &[66]), (15, &[0, 0xd800])]);
        assert_eq!(merge_strings(&a, &b), Some(b.clone()));
        assert_eq!(merge_strings(&b, &a), Some(b.clone()));
        assert_eq!(merge_strings(&a, &block(&[(0, &[66])])), None);
        for end in 0..b.len() {
            assert_eq!(merge_strings(&a, &b[..end]), None);
        }
    }
}
