//! Large cold directories use bounded, authenticated pages; small ones retain
//! their original flat encoding and require no index node.
use crate::base::{Base, flat};
use crate::{Id, Tree};
use bald_relink_reuse::Session;
use std::collections::BTreeMap;
use std::sync::Arc;
pub(crate) const SIZE: usize = 64 * 1024;
const FANOUT: usize = (SIZE - 1) / 48;
type Entry = (u128, u128, Id);
fn index(session: &Session, entries: &[Entry]) -> Id {
    let mut bytes = Vec::with_capacity(1 + entries.len() * 48);
    bytes.push(6);
    for (first, last, child) in entries {
        bytes.extend_from_slice(&first.to_le_bytes());
        bytes.extend_from_slice(&last.to_le_bytes());
        bytes.extend_from_slice(child);
    }
    let key = crate::id(&bytes);
    session.record_owned(key, bytes);
    key
}
pub(crate) fn initial(session: &Session, items: Vec<(u128, Vec<u8>)>) -> Option<Id> {
    let mut entries = Vec::new();
    let mut pending = Vec::new();
    let mut size = 17usize;
    let flush = |pending: &mut Vec<(u128, Vec<u8>)>, entries: &mut Vec<Entry>, size: usize| {
        let first = pending.first()?.0;
        let last = pending.last()?.0;
        let total = size
            .checked_sub(17)?
            .checked_sub(pending.len().checked_mul(32)?)?;
        let chunk = std::mem::take(pending);
        let child = flat(session, &chunk, total)?;
        entries.push((first, last, child));
        Some(())
    };
    for (key, value) in items {
        let added = value.len().checked_add(32)?;
        if !pending.is_empty() && size.checked_add(added)? > SIZE {
            flush(&mut pending, &mut entries, size)?;
            size = 17;
        }
        size = size.checked_add(added)?;
        pending.push((key, value));
    }
    if !pending.is_empty() {
        flush(&mut pending, &mut entries, size)?;
    }
    // An index also bounds absence queries around a single oversized value.
    while entries.len() > FANOUT {
        entries = entries
            .chunks(FANOUT)
            .map(|chunk| (chunk[0].0, chunk[chunk.len() - 1].1, index(session, chunk)))
            .collect();
    }
    Some(index(session, &entries))
}
pub(crate) struct Index<'a>(pub(crate) &'a [[u8; 48]]);
impl<'a> Index<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Option<Self> {
        let (rows, tail) = bytes.strip_prefix(&[6])?.as_chunks::<48>();
        if rows.is_empty() || rows.len() > FANOUT || !tail.is_empty() {
            return None;
        }
        let index = Self(rows);
        let mut previous = None;
        for row in rows {
            let (first, last, child) = Self::entry(row);
            if first > last || previous.is_some_and(|old| old >= first) || child == [0; 16] {
                return None;
            }
            previous = Some(last);
        }
        Some(index)
    }
    pub(crate) fn entry(row: &[u8; 48]) -> Entry {
        (
            u128::from_le_bytes(row[..16].try_into().expect("fixed row")),
            u128::from_le_bytes(row[16..32].try_into().expect("fixed row")),
            row[32..].try_into().expect("fixed row"),
        )
    }
}
impl Tree<'_> {
    pub(crate) fn indexed_get(&self, mut root: Id, key: u128) -> Option<Option<Arc<[u8]>>> {
        for _ in 0..129 {
            let bytes = self.load(root)?;
            if bytes.first() == Some(&1) {
                return Some(Base::new(&bytes)?.get(key)?.map(Arc::from));
            }
            let index = Index::new(&bytes)?;
            let at = index.0.partition_point(|row| Index::entry(row).1 < key);
            let Some(row) = index.0.get(at) else {
                return Some(None);
            };
            let (first, _, child) = Index::entry(row);
            if key < first {
                return Some(None);
            }
            root = child;
        }
        None
    }
    pub(crate) fn indexed_range(
        &self,
        root: Id,
        low: u128,
        high: u128,
        out: &mut BTreeMap<u128, Arc<[u8]>>,
        depth: u16,
    ) -> Option<()> {
        if depth > 128 {
            return None;
        }
        let bytes = self.load(root)?;
        if bytes.first() == Some(&1) {
            let base = Base::new(&bytes)?;
            let first = base.rows.partition_point(|row| Base::key(row) < low);
            for row in &base.rows[first..] {
                let key = Base::key(row);
                if key >= high {
                    break;
                }
                out.insert(key, Arc::from(base.value(row)?));
            }
        } else {
            let index = Index::new(&bytes)?;
            let first = index.0.partition_point(|row| Index::entry(row).1 < low);
            for row in &index.0[first..] {
                let (start, _, child) = Index::entry(row);
                if start >= high {
                    break;
                }
                self.range_base(child, low, high, out, depth + 1)?;
            }
        }
        Some(())
    }
}
