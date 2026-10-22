//! Last-writer byte ownership for the original relocation order.
use bald_elf_types::{
    R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_PLT32,
};
use std::collections::BTreeMap;
use std::ops::Bound::Excluded;
fn field(row: &[u8; 24]) -> Option<(u64, u64)> {
    let width = match u32::from_le_bytes(row[8..12].try_into().ok()?) {
        R_X86_64_NONE => 0,
        R_X86_64_64 | R_X86_64_PC64 => 8,
        R_X86_64_32 | R_X86_64_32S | R_X86_64_PC32 | R_X86_64_PLT32 => 4,
        _ => return None,
    };
    let start = u64::from_le_bytes(row[..8].try_into().ok()?);
    Some((start, start.checked_add(width)?))
}
pub fn survivors(records: &[u8]) -> Option<Vec<u8>> {
    let (rows, tail) = records.as_chunks::<24>();
    if !tail.is_empty() {
        return None;
    }
    let mut result = Vec::with_capacity(rows.len());
    let (mut previous, mut disjoint) = (0, true);
    for row in rows {
        let (start, end) = field(row)?;
        let width = end - start;
        result.push(((1u16 << width) - 1) as u8);
        if width != 0 {
            disjoint &= start >= previous;
            previous = end;
        }
    }
    if disjoint {
        return Some(result);
    }
    let mut covered = BTreeMap::<u64, u64>::new();
    for (i, row) in rows.iter().enumerate().rev() {
        let (start, end) = field(row)?;
        if start == end {
            continue;
        }
        let mut mask = result[i];
        let mut clear = |a: u64, b: u64| {
            for at in a.max(start)..b.min(end) {
                mask &= !(1 << (at - start));
            }
        };
        if let Some((&a, &b)) = covered.range(..=start).next_back() {
            clear(a, b);
        }
        for (&a, &b) in covered.range((Excluded(start), Excluded(end))) {
            clear(a, b);
        }
        result[i] = mask;
        let (mut a, mut b) = (start, end);
        if let Some((&left, &right)) = covered.range(..=a).next_back()
            && right >= a
        {
            a = left;
            b = b.max(right);
        }
        while let Some((&left, &right)) = covered.range(a..=b).next() {
            b = b.max(right);
            covered.remove(&left);
        }
        covered.insert(a, b);
    }
    Some(result)
}
