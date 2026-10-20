//! Small bases preserve the existing flat format; large bases authenticate
//! bounded pages independently, sharing immutable directory branches.
use crate::{Id, empty, id};
use bald_cache_codec::{Cursor, write_blob, write_usize};
use bald_relink_reuse::Session;
const PAGE: usize = 64 << 10;
pub(crate) fn initial(session: &Session, mut items: Vec<(u128, Vec<u8>)>) -> Option<Id> {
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
    if items.len() == 1 || encoded <= PAGE {
        return flat(session, &items, total);
    }
    let mut pages = Vec::new();
    let (mut start, mut size) = (0usize, 0usize);
    for (index, (_, value)) in items.iter().enumerate() {
        let next = size.checked_add(value.len())?;
        let encoded = 17usize
            .checked_add((index - start + 1).checked_mul(32)?)?
            .checked_add(next)?;
        if index > start && encoded > PAGE {
            pages.push((items[start].0, flat(session, &items[start..index], size)?));
            start = index;
            size = value.len();
        } else {
            size = next;
        }
    }
    pages.push((items[start].0, flat(session, &items[start..], size)?));
    Some(directory(session, &pages))
}
fn flat(session: &Session, items: &[(u128, Vec<u8>)], total: usize) -> Option<Id> {
    let mut rows = Vec::with_capacity(items.len().checked_mul(32)?);
    let mut data = Vec::with_capacity(total);
    for (key, value) in items {
        rows.extend_from_slice(&key.to_le_bytes());
        for n in [data.len(), value.len()] {
            write_usize(&mut rows, n);
        }
        data.extend_from_slice(value);
    }
    let mut bytes = Vec::with_capacity(17 + rows.len() + data.len());
    bytes.push(1);
    write_blob(&mut bytes, &rows);
    write_blob(&mut bytes, &data);
    let key = id(&bytes);
    session.record_owned(key, bytes);
    Some(key)
}
fn directory(session: &Session, pages: &[(u128, Id)]) -> Id {
    if pages.len() == 1 {
        return pages[0].1;
    }
    let middle = pages.len() / 2;
    let left = directory(session, &pages[..middle]);
    let right = directory(session, &pages[middle..]);
    let mut bytes = vec![5];
    bytes.extend_from_slice(&pages[middle].0.to_le_bytes());
    bytes.extend_from_slice(&left);
    bytes.extend_from_slice(&right);
    let key = id(&bytes);
    session.record_owned(key, bytes);
    key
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
