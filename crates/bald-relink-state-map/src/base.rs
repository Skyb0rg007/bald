//! Small bases preserve the existing flat format; large bases authenticate
//! bounded pages independently, sharing immutable directory branches.
use crate::{Id, empty, id};
use bald_cache_codec::{Cursor, write_usize};
use bald_relink_reuse::Session;
pub(crate) fn initial(
    session: &Session,
    mut items: Vec<(u128, Vec<u8>)>,
    page: usize,
) -> Option<Id> {
    if items.is_empty() {
        return Some(empty());
    }
    items.sort_unstable_by_key(|item| item.0);
    if items.windows(2).any(|p| p[0].0 == p[1].0) || items.iter().any(|(_, v)| v.is_empty()) {
        return None;
    }
    let total = items
        .iter()
        .try_fold(0usize, |n, (_, v)| n.checked_add(v.len()))?;
    let encoded = 17usize
        .checked_add(items.len().checked_mul(32)?)?
        .checked_add(total)?;
    if encoded > page {
        return crate::pages::initial(session, items, page);
    }
    flat(session, &items, total)
}
pub(crate) fn flat(session: &Session, items: &[(u128, Vec<u8>)], total: usize) -> Option<Id> {
    let rows = items.len().checked_mul(32)?;
    let mut bytes = Vec::with_capacity(17usize.checked_add(rows)?.checked_add(total)?);
    bytes.push(1);
    write_usize(&mut bytes, rows);
    let mut offset = 0usize;
    for (key, value) in items {
        if value.is_empty() {
            return None;
        }
        bytes.extend_from_slice(&key.to_le_bytes());
        write_usize(&mut bytes, offset);
        write_usize(&mut bytes, value.len());
        offset = offset.checked_add(value.len())?;
    }
    if offset != total {
        return None;
    }
    write_usize(&mut bytes, total);
    for (_, value) in items {
        bytes.extend_from_slice(value);
    }
    let key = id(&bytes);
    session.record_owned(key, bytes);
    Some(key)
}

pub(crate) struct Branch {
    pub(crate) pivot: u128,
    pub(crate) left: Id,
    pub(crate) right: Id,
}
impl Branch {
    pub(crate) fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 49 || bytes[0] != 5 {
            return None;
        }
        Some(Self {
            pivot: u128::from_le_bytes(bytes[1..17].try_into().ok()?),
            left: bytes[17..33].try_into().ok()?,
            right: bytes[33..].try_into().ok()?,
        })
    }
}
pub(crate) struct Base<'a> {
    pub(crate) rows: &'a [[u8; 32]],
    data: &'a [u8],
}
impl<'a> Base<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Option<Self> {
        let mut c = Cursor::new(bytes.strip_prefix(&[1])?);
        let (rows, tail) = c.blob()?.as_chunks::<32>();
        let data = c.blob()?;
        (tail.is_empty() && c.is_done()).then_some(Self { rows, data })
    }
    pub(crate) fn key(row: &[u8; 32]) -> u128 {
        u128::from_le_bytes(row[..16].try_into().expect("fixed row"))
    }
    pub(crate) fn value(&self, row: &[u8; 32]) -> Option<&'a [u8]> {
        let start = usize::try_from(u64::from_le_bytes(row[16..24].try_into().ok()?)).ok()?;
        let len = usize::try_from(u64::from_le_bytes(row[24..].try_into().ok()?)).ok()?;
        self.data.get(start..start.checked_add(len)?)
    }
    pub(crate) fn get(&self, key: u128) -> Option<Option<&'a [u8]>> {
        let at = self.rows.partition_point(|row| Self::key(row) < key);
        let Some(row) = self.rows.get(at).filter(|row| Self::key(row) == key) else {
            return Some(None);
        };
        Some(Some(self.value(row)?))
    }
}

// Small fixed-width directory edits need one payload, rather than a value,
// leaf and overlay. Larger bases and structural edits keep sparse updates.
pub(crate) fn replace(bytes: &[u8], key: u128, value: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > 1024 || value.is_empty() {
        return None;
    }
    let base = Base::new(bytes)?;
    let current = base.get(key)??;
    if current.len() != value.len() {
        return None;
    }
    // Legacy readers accept noncanonical rows. Copying a value in-place must
    // never modify another row that happens to alias the same payload range.
    let mut end = 0usize;
    for row in base.rows {
        let value = base.value(row)?;
        if value.is_empty() || !std::ptr::eq(value.as_ptr(), base.data.get(end..)?.as_ptr()) {
            return None;
        }
        end = end.checked_add(value.len())?;
    }
    if end != base.data.len() {
        return None;
    }
    let at = current.as_ptr().addr().checked_sub(bytes.as_ptr().addr())?;
    let mut replaced = bytes.to_vec();
    replaced
        .get_mut(at..at.checked_add(value.len())?)?
        .copy_from_slice(value);
    Some(replaced)
}
