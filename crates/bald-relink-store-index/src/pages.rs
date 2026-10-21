use crate::types::{Entry, Key, Location, Page};
pub const SIZE: usize = 64 << 10;
const LEAF: &[u8; 8] = b"BRSLF005";
const DIRECTORY: &[u8; 8] = b"BRSDR005";
const LEAF_COUNT: usize = (SIZE - 16) / 48;
const CHILD_COUNT: usize = (SIZE - 16) / 80;

fn header(magic: &[u8; 8], count: usize, capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(magic);
    out.extend_from_slice(&(count as u64).to_le_bytes());
    out
}
fn stored(bytes: &[u8], put: &mut impl FnMut(&[u8]) -> Option<Location>) -> Option<Location> {
    let location = put(bytes)?;
    (location == Location::new(location.offset, bytes)).then_some(location)
}

/// Build the cold sorted metadata index once. Warm updates use an independent
/// persistent overlay and leave these pages unchanged.
pub fn initial(entries: &[Entry], mut put: impl FnMut(&[u8]) -> Option<Location>) -> Option<Page> {
    if entries.is_empty() || entries.windows(2).any(|pair| pair[0].key >= pair[1].key) {
        return None;
    }
    let mut pages = Vec::with_capacity(entries.len().div_ceil(LEAF_COUNT));
    for chunk in entries.chunks(LEAF_COUNT) {
        let mut bytes = header(LEAF, chunk.len(), 16 + chunk.len() * 48);
        let mut logical = 0usize;
        let mut payload_end = 0;
        for entry in chunk {
            if entry.value.len == 0 {
                return None;
            }
            logical = logical.checked_add(48)?.checked_add(entry.value.len)?;
            payload_end = payload_end.max(entry.value.end()?);
            bytes.extend_from_slice(&entry.key);
            entry.value.encode(&mut bytes);
        }
        let location = stored(&bytes, &mut put)?;
        if payload_end > location.offset {
            return None;
        }
        pages.push(Page {
            first: chunk.first()?.key,
            last: chunk.last()?.key,
            location,
            count: chunk.len(),
            logical,
        });
    }
    while pages.len() > 1 {
        let mut parents = Vec::with_capacity(pages.len().div_ceil(CHILD_COUNT));
        for chunk in pages.chunks(CHILD_COUNT) {
            let mut bytes = header(DIRECTORY, chunk.len(), 16 + chunk.len() * 80);
            let (mut count, mut logical, mut end) = (0usize, 0usize, 0usize);
            for child in chunk {
                child.encode(&mut bytes);
                count = count.checked_add(child.count)?;
                logical = logical.checked_add(child.logical)?;
                end = end.max(child.location.end()?);
            }
            let location = stored(&bytes, &mut put)?;
            if end > location.offset {
                return None;
            }
            parents.push(Page {
                first: chunk.first()?.first,
                last: chunk.last()?.last,
                location,
                count,
                logical,
            });
        }
        pages = parents;
    }
    pages.pop()
}

enum View<'a> {
    Leaf(&'a [[u8; 48]]),
    Directory(&'a [[u8; 80]]),
}
fn entry(row: &[u8; 48]) -> Option<Entry> {
    Some(Entry {
        key: row[..16].try_into().ok()?,
        value: Location::decode(&row[16..])?,
    })
}
fn checked(page: Page, bytes: &[u8]) -> Option<View<'_>> {
    if page.location.len > SIZE || page.location != Location::new(page.location.offset, bytes) {
        return None;
    }
    let n = usize::try_from(u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?)).ok()?;
    let rows = bytes.get(16..)?;
    let (first, last, count, logical, view) = if bytes.get(..8)? == LEAF {
        let (rows, tail) = rows.as_chunks::<48>();
        if !tail.is_empty() || rows.is_empty() || rows.len() != n {
            return None;
        }
        let mut previous = None;
        let mut logical = 0usize;
        for row in rows {
            let entry = entry(row)?;
            if previous.is_some_and(|key| key >= entry.key)
                || entry.value.len == 0
                || entry.value.end()? > page.location.offset
            {
                return None;
            }
            previous = Some(entry.key);
            logical = logical.checked_add(48)?.checked_add(entry.value.len)?;
        }
        (
            entry(rows.first()?)?.key,
            entry(rows.last()?)?.key,
            rows.len(),
            logical,
            View::Leaf(rows),
        )
    } else if bytes.get(..8)? == DIRECTORY {
        let (rows, tail) = rows.as_chunks::<80>();
        if !tail.is_empty() || rows.is_empty() || rows.len() != n {
            return None;
        }
        let (mut count, mut logical) = (0usize, 0usize);
        let mut previous = None;
        for row in rows {
            let child = Page::decode(row)?;
            if previous.is_some_and(|last| last >= child.first)
                || child.location.len > SIZE
                || child.location.end()? > page.location.offset
            {
                return None;
            }
            previous = Some(child.last);
            count = count.checked_add(child.count)?;
            logical = logical.checked_add(child.logical)?;
        }
        (
            Page::decode(rows.first()?)?.first,
            Page::decode(rows.last()?)?.last,
            count,
            logical,
            View::Directory(rows),
        )
    } else {
        return None;
    };
    (page.first == first && page.last == last && page.count == count && page.logical == logical)
        .then_some(view)
}

/// Outer None is a broken proof; inner None is authenticated absence.
/// The caller has already authenticated the root certificate, including its
/// key bounds and logical-byte budget, before invoking this traversal.
pub fn find(
    mut page: Page,
    key: Key,
    payload_end: usize,
    mut load: impl FnMut(Location) -> Option<std::sync::Arc<[u8]>>,
) -> Option<Option<Location>> {
    for _ in 0..128 {
        if page.location.end()? > payload_end
            || !(64..=SIZE).contains(&page.location.len)
            || page.first > page.last
            || page.count == 0
            || page.logical < page.count.checked_mul(49)?
        {
            return None;
        }
        if key < page.first || key > page.last {
            return Some(None);
        }
        let bytes = load(page.location)?;
        match checked(page, &bytes)? {
            View::Leaf(rows) => {
                let at = rows.partition_point(|row| row[..16] < key[..]);
                return if let Some(row) = rows.get(at)
                    && row[..16] == key[..]
                {
                    Some(Some(entry(row)?.value))
                } else {
                    Some(None)
                };
            }
            View::Directory(rows) => {
                let at = rows.partition_point(|row| row[16..32] < key[..]);
                let Some(row) = rows.get(at) else {
                    return Some(None);
                };
                page = Page::decode(row)?;
            }
        }
    }
    None
}
