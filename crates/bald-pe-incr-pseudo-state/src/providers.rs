//! Canonical IAT spellings retained for requests through derived source names.
use std::collections::BTreeMap;
const ROW: usize = 24;
#[derive(Clone, Copy)]
struct Names<'a> {
    bytes: &'a [u8],
}
fn word(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}
fn key(row: &[u8]) -> u128 {
    u128::from_le_bytes(row[..16].try_into().unwrap())
}
impl<'a> Names<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self { bytes });
        }
        let count = word(bytes, 0)?;
        let mut next = 4usize.checked_add(count.checked_mul(ROW)?)?;
        let rows = bytes.get(4..next)?.as_chunks::<ROW>().0;
        let mut previous = None;
        for row in rows {
            let id = key(row);
            if previous.is_some_and(|old| old >= id) || word(row, 16)? != next {
                return None;
            }
            next = next.checked_add(word(row, 20)?)?;
            let name = bytes.get(word(row, 16)?..next)?;
            if name.len() <= 6 || !name.starts_with(b"__imp_") || name.contains(&0) {
                return None;
            }
            previous = Some(id);
        }
        (next == bytes.len()).then_some(Self { bytes })
    }
    pub(crate) fn encoded(self) -> &'a [u8] {
        self.bytes
    }
    pub fn get(self, wanted: u128) -> Option<&'a [u8]> {
        if self.bytes.is_empty() {
            return None;
        }
        let count = word(self.bytes, 0)?;
        let rows = self
            .bytes
            .get(4..4usize.checked_add(count.checked_mul(ROW)?)?)?
            .as_chunks::<ROW>()
            .0;
        let row = rows.get(rows.binary_search_by_key(&wanted, |row| key(row)).ok()?)?;
        let start = word(row, 16)?;
        self.bytes.get(start..start.checked_add(word(row, 20)?)?)
    }
}
fn encode_names<'a>(names: impl Iterator<Item = (u128, &'a [u8])>) -> Option<Vec<u8>> {
    let mut sorted = BTreeMap::new();
    for (key, name) in names {
        if sorted.insert(key, name).is_some_and(|old| old != name) {
            return None;
        }
    }
    if sorted.is_empty() {
        return Some(Vec::new());
    }
    let total = sorted.values().try_fold(
        4usize.checked_add(sorted.len().checked_mul(ROW)?)?,
        |n, name| n.checked_add(name.len()),
    )?;
    if total > u32::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.resize(4usize.checked_add(sorted.len().checked_mul(ROW)?)?, 0);
    out[..4].copy_from_slice(&u32::try_from(sorted.len()).ok()?.to_le_bytes());
    for (i, (key, name)) in sorted.into_iter().enumerate() {
        let at = 4 + i * ROW;
        out[at..at + 16].copy_from_slice(&key.to_le_bytes());
        let start = u32::try_from(out.len()).ok()?;
        out[at + 16..at + 20].copy_from_slice(&start.to_le_bytes());
        out[at + 20..at + 24].copy_from_slice(&u32::try_from(name.len()).ok()?.to_le_bytes());
        out.extend_from_slice(name);
    }
    Names::parse(&out)?;
    Some(out)
}

/// Provider spellings and exact source scopes share the ledger checksum.
#[derive(Clone, Copy)]
pub struct View<'a> {
    bytes: &'a [u8],
    names: Names<'a>,
    scopes: &'a [u8],
}
impl<'a> View<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (names, scopes) = if bytes.is_empty() {
            (bytes, bytes)
        } else {
            let end = 4usize.checked_add(word(bytes, 0)?)?;
            (bytes.get(4..end)?, bytes.get(end..)?)
        };
        if !scopes.is_empty() {
            bald_pe_incr_pseudo_scopes::View::parse(scopes)?;
        }
        Some(Self {
            bytes,
            names: Names::parse(names)?,
            scopes,
        })
    }
    pub(crate) fn encoded(self) -> &'a [u8] {
        self.bytes
    }
    pub fn get(self, key: u128) -> Option<&'a [u8]> {
        self.names.get(key)
    }
    pub fn scopes(self) -> Option<bald_pe_incr_pseudo_scopes::View<'a>> {
        bald_pe_incr_pseudo_scopes::View::parse(self.scopes)
    }
    pub(crate) fn authenticated_len(self) -> usize {
        if self.bytes.is_empty() {
            0
        } else {
            4 + self.names.encoded().len()
                + self.scopes().map_or(0, |scope| scope.authenticated_len())
        }
    }
    pub(crate) fn replace_scopes(self, scopes: &[u8]) -> Option<Vec<u8>> {
        pack(self.names.encoded(), scopes)
    }
}
fn pack(names: &[u8], scopes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&u32::try_from(names.len()).ok()?.to_le_bytes());
    out.extend_from_slice(names);
    out.extend_from_slice(scopes);
    View::parse(&out)?;
    Some(out)
}
pub(crate) fn encode<'a>(
    names: impl Iterator<Item = (u128, &'a [u8])>,
    previous: View<'_>,
) -> Option<Vec<u8>> {
    pack(&encode_names(names)?, previous.scopes)
}
