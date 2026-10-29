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
        if x != 0 && y != 0 {
            return None;
        }
        let end_a = a.checked_add(2 + x * 2)?;
        let end_b = b.checked_add(2 + y * 2)?;
        let (first, second) = (left.get(a..end_a)?, right.get(b..end_b)?);
        merged.extend_from_slice(if x != 0 { first } else { second });
        (a, b) = (end_a, end_b);
    }
    (a == left.len() && b == right.len()).then_some(merged)
}
