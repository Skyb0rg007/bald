//! Bounded compact tuples of host indices. The header records tuple width;
//! semantic index bounds and cache authentication remain with the caller.
use crate::{Cursor, write_usize};
use alloc::vec::Vec;
use bald_binary_read::leb128::read_uleb128;
use bald_binary_write::write_uleb128;

const MAGIC: &[u8; 7] = b"BIDXTUP";

pub fn encode<const N: usize>(rows: &[[usize; N]]) -> Option<Vec<u8>> {
    if !(1..=255).contains(&N) {
        return None;
    }
    let size = rows.iter().flatten().try_fold(16usize, |size, &index| {
        size.checked_add((usize::BITS - index.leading_zeros()).max(1).div_ceil(7) as usize)
    })?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC);
    out.push(N as u8);
    write_usize(&mut out, rows.len());
    for &index in rows.iter().flatten() {
        write_uleb128(&mut out, index as u64);
    }
    Some(out)
}

pub fn decode<const N: usize>(bytes: &[u8]) -> Option<Vec<[usize; N]>> {
    if !(1..=255).contains(&N) {
        return None;
    }
    let mut cursor = Cursor::new(bytes);
    if cursor.take(7)? != MAGIC || cursor.take(1)? != [N as u8] {
        return None;
    }
    let count = cursor.count(N)?;
    let payload = cursor.remaining();
    let mut position = 0;
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let mut row = [0; N];
        for index in &mut row {
            *index = usize::try_from(read_uleb128(payload, &mut position).ok()?).ok()?;
        }
        rows.push(row);
    }
    (position == payload.len()).then_some(rows)
}

#[cfg(test)]
mod tests;
