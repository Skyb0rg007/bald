//! Borrowed immutable defaults keep the rewritten root tail proportional to edits.
use crate::{Bytes, Roots, key};
use bald_cache_codec::Cursor;

pub(super) fn zeros(rows: &[[u8; 40]], width: usize, accept: impl Fn(u8) -> bool) -> Box<[u8]> {
    let mut out = Vec::new();
    for row in rows.iter().filter(|r| accept(r[16])) {
        out.extend_from_slice(&row[..16]);
        out.resize(out.len() + width - 16, 0);
    }
    out.into_boxed_slice()
}
pub(super) fn find(bytes: &[u8], width: usize, wanted: u128) -> Option<&[u8]> {
    let mut left = 0;
    let mut right = bytes.len() / width;
    while left < right {
        let mid = left + (right - left) / 2;
        let row = &bytes[mid * width..(mid + 1) * width];
        match key(row).cmp(&wanted) {
            std::cmp::Ordering::Equal => return Some(row),
            std::cmp::Ordering::Less => left = mid + 1,
            std::cmp::Ordering::Greater => right = mid,
        }
    }
    None
}
#[inline(always)]
pub(super) fn parse<'a>(
    c: &mut Cursor<'a>,
    roots: &[u8],
    width: usize,
    expected: usize,
    accept: impl Fn(u8) -> bool,
) -> Option<&'a [u8]> {
    if expected == 0 {
        return Some(&[]);
    }
    let count = c.count(width)?;
    if count != expected {
        return None;
    }
    let bytes = c.take(count.checked_mul(width)?)?;
    parse_present(roots, bytes, width, accept)
}
#[inline(never)]
fn parse_present<'a>(
    roots: &[u8],
    bytes: &'a [u8],
    width: usize,
    accept: impl Fn(u8) -> bool,
) -> Option<&'a [u8]> {
    let rows = roots.as_chunks::<40>().0;
    let mut previous = None;
    for row in bytes.chunks_exact(width) {
        let wanted = key(row);
        if previous.is_some_and(|old| old >= wanted) {
            return None;
        }
        let start = rows.partition_point(|r| key(r) < wanted);
        if !rows[start..]
            .iter()
            .take_while(|r| key(*r) == wanted)
            .any(|r| accept(r[16]))
        {
            return None;
        }
        previous = Some(wanted);
    }
    Some(bytes)
}
impl Roots<'_> {
    /// Move cold-record defaults into the immutable prefix before publication.
    pub fn seal(&mut self) {
        let mut boundaries = self.initial_boundaries.slice().to_vec();
        for row in boundaries.as_chunks_mut::<24>().0 {
            if let Some((symbol, offset)) = self.boundaries.get(&key(row)) {
                row[16..20].copy_from_slice(&symbol.to_le_bytes());
                row[20..24].copy_from_slice(&offset.to_le_bytes());
            }
        }
        self.initial_boundaries = Bytes::Owned(boundaries.into_boxed_slice());
        self.boundaries.clear();
        let mut sizes = self.initial_sizes.slice().to_vec();
        for row in sizes.as_chunks_mut::<20>().0 {
            if let Some(size) = self.private_sizes.get(&key(row)) {
                row[16..20].copy_from_slice(&size.to_le_bytes());
            }
        }
        self.initial_sizes = Bytes::Owned(sizes.into_boxed_slice());
        self.private_sizes.clear();
    }
}
