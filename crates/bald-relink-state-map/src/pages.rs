//! Large cold directories use bounded, authenticated pages; small ones retain
//! their original flat encoding and require no index node.
use crate::Id;
use crate::base::flat;
use bald_relink_reuse::Session;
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
pub(crate) fn initial(session: &Session, items: Vec<(u128, Vec<u8>)>, page: usize) -> Option<Id> {
    let mut entries = Vec::new();
    let mut items = items.into_iter();
    while !items.as_slice().is_empty() {
        let (mut count, mut size) = (0usize, 17usize);
        for (_, value) in items.as_slice() {
            let next = size.checked_add(value.len().checked_add(32)?)?;
            if count > 0 && next > page {
                break;
            }
            count += 1;
            size = next;
        }
        let chunk = items.as_slice().get(..count)?;
        let (first, last) = (chunk.first()?.0, chunk.last()?.0);
        let total = size.checked_sub(17)?.checked_sub(count.checked_mul(32)?)?;
        let child = if count == items.len() {
            // Free the large input allocation before encoding the final page.
            let mut tail = Vec::new();
            for row in std::mem::take(&mut items) {
                tail.push(row);
            }
            flat(session, &tail, total)?
        } else {
            flat(session, chunk, total)?
        };
        entries.push((first, last, child));
        items.by_ref().take(count).for_each(drop);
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
    pub(crate) fn view(bytes: &'a [u8]) -> Option<Self> {
        let (rows, tail) = bytes.strip_prefix(&[6])?.as_chunks::<48>();
        if rows.is_empty() || rows.len() > FANOUT || !tail.is_empty() {
            return None;
        }
        Some(Self(rows))
    }
    pub(crate) fn new(bytes: &'a [u8]) -> Option<Self> {
        let index = Self::view(bytes)?;
        let mut previous = None;
        for row in index.0 {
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
