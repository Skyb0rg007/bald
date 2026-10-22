//! Exact, borrowed reverse directories for private targets and boundary sources.
use crate::{Root, root};
use bald_cache_codec::Cursor;

pub(super) fn owner(row: &[u8]) -> u32 {
    u32::from_le_bytes(row[17..21].try_into().unwrap())
}
pub(super) fn symbol(row: &[u8]) -> Option<u32> {
    u32::from_le_bytes([row[21], row[22], row[23], 0]).checked_sub(1)
}
fn number(row: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(row[at..at + 4].try_into().unwrap())
}
pub(super) fn record(rows: &[[u8; 40]], kind: u8) -> Box<[u8]> {
    let mut entries: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r[16] == kind || kind == 8 && matches!(r[16], 9 | 10))
        .map(|(i, r)| (owner(r), u32::try_from(i).expect("PE root index fits u32")))
        .collect();
    entries.sort_unstable();
    entries
        .into_iter()
        .flat_map(|(owner, index)| {
            let mut bytes = [0; 8];
            bytes[..4].copy_from_slice(&owner.to_le_bytes());
            bytes[4..].copy_from_slice(&index.to_le_bytes());
            bytes
        })
        .collect()
}
#[inline(always)]
pub(super) fn parse<'a>(
    c: &mut Cursor<'a>,
    rows: &[u8],
    kind: u8,
    expected: usize,
) -> Option<&'a [u8]> {
    if expected == 0 {
        return Some(&[]);
    }
    let count = c.count(8)?;
    if count != expected {
        return None;
    }
    let bytes = c.take(count.checked_mul(8)?)?;
    parse_present(rows, bytes, kind)
}
#[inline(never)]
fn parse_present<'a>(rows: &[u8], bytes: &'a [u8], kind: u8) -> Option<&'a [u8]> {
    let mut previous = None;
    for entry in bytes.as_chunks::<8>().0 {
        let id = number(entry, 0);
        let index = number(entry, 4);
        let row = rows.as_chunks::<40>().0.get(index as usize)?;
        if (row[16] != kind && !(kind == 8 && matches!(row[16], 9 | 10)))
            || owner(row) != id
            || previous.is_some_and(|old| old >= (id, index))
        {
            return None;
        }
        previous = Some((id, index));
    }
    Some(bytes)
}
pub(super) fn lookup<'a>(
    rows: &'a [u8],
    directory: &'a [u8],
    owner: u32,
) -> impl Iterator<Item = Root> + 'a {
    let entries = directory.as_chunks::<8>().0;
    let start = entries.partition_point(|e| number(e, 0) < owner);
    entries[start..]
        .iter()
        .take_while(move |e| number(*e, 0) == owner)
        .map(move |e| root(&rows.as_chunks::<40>().0[number(e, 4) as usize]))
}
impl super::Roots<'_> {
    pub fn private_for_owner(&self, owner: u32) -> impl Iterator<Item = Root> + '_ {
        lookup(self.bytes(), self.private.slice(), owner)
    }
    pub fn sources_for_owner(&self, owner: u32) -> impl Iterator<Item = Root> + '_ {
        lookup(self.bytes(), self.sources.slice(), owner)
    }
    #[inline(always)]
    pub fn has_private_sections(&self) -> bool {
        !self.private.slice().is_empty()
    }
    #[inline(always)]
    pub fn has_boundary_sources(&self) -> bool {
        !self.sources.slice().is_empty()
    }
    #[inline(always)]
    pub fn valid_owners(&self, count: usize) -> bool {
        [&self.private, &self.sources].iter().all(|d| {
            d.slice()
                .as_chunks::<8>()
                .0
                .last()
                .is_none_or(|row| (number(row, 0) as usize) < count)
        })
    }
}
