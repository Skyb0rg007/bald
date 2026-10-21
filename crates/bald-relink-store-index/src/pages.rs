use crate::types::{Entry, Key, Location, Page};
pub const SIZE: usize = 64 << 10;
const LEAF: &[u8; 8] = b"BRSLF005";
const DIRECTORY: &[u8; 8] = b"BRSDR005";
const LEAF_COUNT: usize = (SIZE - 16) / 48;
const CHILD_COUNT: usize = (SIZE - 16) / 80;

/// Exact metadata-page bytes, excluding the enclosing store certificate/footer.
pub fn encoded_size(count: usize) -> Option<usize> {
    if count == 0 {
        return None;
    }
    let mut pages = count.div_ceil(LEAF_COUNT);
    let mut size = count.checked_mul(48)?.checked_add(pages.checked_mul(16)?)?;
    while pages > 1 {
        let parents = pages.div_ceil(CHILD_COUNT);
        size = size
            .checked_add(pages.checked_mul(80)?)?
            .checked_add(parents.checked_mul(16)?)?;
        pages = parents;
    }
    Some(size)
}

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
pub fn initial(entries: &[Entry], put: impl FnMut(&[u8]) -> Option<Location>) -> Option<Page> {
    initial_from(entries.len(), |i| entries.get(i).copied(), put)
}

/// Build from a sorted accessor without allocating another complete entry table.
pub fn initial_from(
    count: usize,
    mut entry: impl FnMut(usize) -> Option<Entry>,
    mut put: impl FnMut(&[u8]) -> Option<Location>,
) -> Option<Page> {
    if count == 0 {
        return None;
    }
    let mut pages = Vec::with_capacity(count.div_ceil(LEAF_COUNT));
    let mut previous = None;
    for start in (0..count).step_by(LEAF_COUNT) {
        let len = (count - start).min(LEAF_COUNT);
        let mut bytes = header(LEAF, len, 16 + len * 48);
        let (mut first, mut last) = (None, None);
        let mut logical = 0usize;
        let mut payload_end = 0;
        for i in start..start + len {
            let entry = entry(i)?;
            if entry.value.len == 0 || previous.is_some_and(|key| key >= entry.key) {
                return None;
            }
            first.get_or_insert(entry.key);
            last = Some(entry.key);
            previous = Some(entry.key);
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
            first: first?,
            last: last?,
            location,
            count: len,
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

struct Cached {
    page: Page,
    bytes: std::sync::Arc<[u8]>,
    directory: bool,
}
impl Cached {
    fn view(&self) -> View<'_> {
        // Construction authenticates and validates the complete bounded page.
        if self.directory {
            View::Directory(self.bytes[16..].as_chunks::<80>().0)
        } else {
            View::Leaf(self.bytes[16..].as_chunks::<48>().0)
        }
    }
}
#[derive(Default)]
pub struct Reader {
    pages: std::sync::Mutex<std::collections::BTreeMap<usize, std::sync::Arc<Cached>>>,
}
fn bounds(page: Page, end: usize) -> Option<()> {
    (page.location.end()? <= end
        && (64..=SIZE).contains(&page.location.len)
        && page.first <= page.last
        && page.count != 0
        && page.logical >= page.count.checked_mul(49)?)
    .then_some(())
}
impl Reader {
    fn page(
        &self,
        page: Page,
        load: &mut impl FnMut(Location) -> Option<std::sync::Arc<[u8]>>,
    ) -> Option<std::sync::Arc<Cached>> {
        if let Some(cached) = self.pages.lock().ok()?.get(&page.location.offset).cloned() {
            return (cached.page == page).then_some(cached);
        }
        let bytes = load(page.location)?;
        let directory = matches!(checked(page, &bytes)?, View::Directory(_));
        let cached = std::sync::Arc::new(Cached {
            page,
            bytes,
            directory,
        });
        let mut pages = self.pages.lock().ok()?;
        let result = pages.entry(page.location.offset).or_insert(cached).clone();
        (result.page == page).then_some(result)
    }
    /// Outer None is broken proof; inner None is authenticated absence.
    /// The root certificate and its logical-byte budget are authenticated by
    /// the enclosing store before this bounded traversal.
    pub fn find(
        &self,
        mut page: Page,
        key: Key,
        end: usize,
        mut load: impl FnMut(Location) -> Option<std::sync::Arc<[u8]>>,
    ) -> Option<Option<Location>> {
        for _ in 0..128 {
            bounds(page, end)?;
            if key < page.first || key > page.last {
                return Some(None);
            }
            let cached = self.page(page, &mut load)?;
            match cached.view() {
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
    /// Used for intentional capacity eviction and compaction only.
    pub fn visit(
        &self,
        page: Page,
        end: usize,
        mut load: impl FnMut(Location) -> Option<std::sync::Arc<[u8]>>,
        mut visit: impl FnMut(Entry) -> Option<()>,
    ) -> Option<()> {
        fn walk(
            reader: &Reader,
            page: Page,
            end: usize,
            depth: usize,
            load: &mut impl FnMut(Location) -> Option<std::sync::Arc<[u8]>>,
            visit: &mut impl FnMut(Entry) -> Option<()>,
        ) -> Option<()> {
            if depth >= 128 {
                return None;
            }
            bounds(page, end)?;
            let cached = reader.page(page, load)?;
            match cached.view() {
                View::Leaf(rows) => {
                    for row in rows {
                        visit(entry(row)?)?;
                    }
                }
                View::Directory(rows) => {
                    for row in rows {
                        walk(reader, Page::decode(row)?, end, depth + 1, load, visit)?;
                    }
                }
            }
            Some(())
        }
        walk(self, page, end, 0, &mut load, &mut visit)
    }
}
/// A single lookup without retaining a page cache across calls.
pub fn find(
    page: Page,
    key: Key,
    end: usize,
    load: impl FnMut(Location) -> Option<std::sync::Arc<[u8]>>,
) -> Option<Option<Location>> {
    Reader::default().find(page, key, end, load)
}
