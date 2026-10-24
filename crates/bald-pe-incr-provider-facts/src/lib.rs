//! Bounded per-name provider facts beneath a source-authenticated index root.
//! Stable page addresses bound retained history by peak tree size. Parent
//! content hashes reject stale pages after incomplete optional publication.
#![forbid(unsafe_code)]
pub mod codec;
use bald_cache_codec::Cursor;
use bald_relink_reuse::Key;

const LEAF: &[u8; 8] = b"PEPRLEF1";
const BRANCH: &[u8; 8] = b"PEPRBRN1";
const HEAD: &[u8; 8] = b"PEPRIDX1";
const PAGE: usize = 128;
pub type Record = ([u8; 16], Vec<u8>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fact {
    pub name: u128,
    /// ABS, COMMON, or COMMON alignment, respectively.
    pub kind: u8,
    pub value: u64,
}
impl Fact {
    fn key(self) -> (u128, u8) {
        (self.name, self.kind)
    }
    fn valid(self) -> bool {
        match self.kind {
            1 => self.value <= u64::from(u32::MAX),
            3 => self.value != 0 && self.value <= u64::from(u32::MAX),
            4 => self.value.is_power_of_two() && self.value < 1 << 32,
            _ => false,
        }
    }
}
fn head_key(generation: [u8; 16], owner: u32) -> [u8; 16] {
    let mut key = Key::with_capacity(56);
    key.bytes(b"pe-provider-index-owner-v1");
    key.bytes(&generation);
    key.word(u64::from(owner));
    key.finish()
}
fn node_key(bytes: &[u8]) -> [u8; 16] {
    let mut key = Key::with_capacity(48);
    key.bytes(b"pe-provider-index-node-v1");
    key.bytes(bytes);
    key.finish()
}
fn page_key(generation: [u8; 16], owner: u32, page: u64) -> [u8; 16] {
    let mut key = Key::with_capacity(64);
    key.bytes(b"pe-provider-index-page-v1");
    key.bytes(&generation);
    key.word(u64::from(owner));
    key.word(page);
    key.finish()
}
fn build(
    rows: &[Fact],
    records: &mut Vec<Record>,
    generation: [u8; 16],
    owner: u32,
    page: u64,
) -> Option<[u8; 16]> {
    let mut bytes = Vec::new();
    if rows.len() <= PAGE {
        bytes.reserve_exact(16 + 25 * rows.len());
        bytes.extend_from_slice(LEAF);
        bytes.extend_from_slice(&(rows.len() as u64).to_le_bytes());
        for row in rows {
            bytes.extend_from_slice(&row.name.to_le_bytes());
            bytes.push(row.kind);
            bytes.extend_from_slice(&row.value.to_le_bytes());
        }
    } else {
        let middle = rows.len() / 2;
        let left_page = page.checked_mul(2)?;
        let left = build(&rows[..middle], records, generation, owner, left_page)?;
        let right = build(
            &rows[middle..],
            records,
            generation,
            owner,
            left_page.checked_add(1)?,
        )?;
        bytes.reserve_exact(57);
        bytes.extend_from_slice(BRANCH);
        bytes.extend_from_slice(&rows[middle].name.to_le_bytes());
        bytes.push(rows[middle].kind);
        bytes.extend_from_slice(&left);
        bytes.extend_from_slice(&right);
    }
    let key = node_key(&bytes);
    records.push((page_key(generation, owner, page), bytes));
    Some(key)
}
/// Stage the root together with its referenced pages after the main image
/// commits. Missing pages can only fail a lookup, including partial publication.
pub fn encode(
    generation: [u8; 16],
    owner: u32,
    guard: u64,
    mut rows: Vec<Fact>,
) -> Option<Vec<Record>> {
    if rows.is_empty() {
        return Some(Vec::new());
    }
    rows.sort_unstable_by_key(|row| row.key());
    if rows.iter().any(|row| !row.valid()) || rows.windows(2).any(|p| p[0].key() >= p[1].key()) {
        return None;
    }
    let mut records = Vec::new();
    let root = build(&rows, &mut records, generation, owner, 1)?;
    let mut head = Vec::with_capacity(32);
    head.extend_from_slice(HEAD);
    head.extend_from_slice(&guard.to_le_bytes());
    head.extend_from_slice(&root);
    records.push((head_key(generation, owner), head));
    Some(records)
}
/// An unchanged name may outlive unrelated edits to its owner's invariants.
/// Prove it against the current small root, without decoding that owner's
/// complete binding list. Every requested page remains independently sealed.
pub fn lookup<D: AsRef<[u8]>>(
    generation: [u8; 16],
    owner: u32,
    guard: u64,
    name: u128,
    kind: u8,
    mut load: impl FnMut([u8; 16]) -> Option<D>,
) -> Option<u64> {
    let head = load(head_key(generation, owner))?;
    let mut c = Cursor::new(head.as_ref());
    if c.take(8)? != HEAD || c.word()? != guard {
        return None;
    }
    let mut key = c.array()?;
    if !c.is_done() {
        return None;
    }
    let target = (name, kind);
    let mut page = 1u64;
    let (mut lower, mut upper) = (None, None);
    for _ in 0..64 {
        let bytes = load(page_key(generation, owner, page))?;
        let bytes = bytes.as_ref();
        if bytes.len() > 16 + 25 * PAGE || node_key(bytes) != key {
            return None;
        }
        let mut c = Cursor::new(bytes);
        match c.take(8)? {
            prefix if prefix == LEAF => {
                let rows = c.list(25, |c| {
                    Some(Fact {
                        name: u128::from_le_bytes(c.array()?),
                        kind: c.take(1)?[0],
                        value: c.word()?,
                    })
                })?;
                if !c.is_done()
                    || rows.is_empty()
                    || rows.len() > PAGE
                    || rows.iter().any(|r| {
                        !r.valid()
                            || lower.is_some_and(|bound| r.key() < bound)
                            || upper.is_some_and(|bound| r.key() >= bound)
                    })
                    || rows.windows(2).any(|p| p[0].key() >= p[1].key())
                {
                    return None;
                }
                return rows
                    .binary_search_by_key(&target, |r| r.key())
                    .ok()
                    .map(|i| rows[i].value);
            }
            prefix if prefix == BRANCH => {
                let pivot = (u128::from_le_bytes(c.array()?), c.take(1)?[0]);
                let left = c.array()?;
                let right = c.array()?;
                if !c.is_done()
                    || lower.is_some_and(|bound| pivot <= bound)
                    || upper.is_some_and(|bound| pivot >= bound)
                {
                    return None;
                }
                page = page.checked_mul(2)?;
                if target < pivot {
                    key = left;
                    upper = Some(pivot);
                } else {
                    key = right;
                    lower = Some(pivot);
                    page = page.checked_add(1)?;
                }
            }
            _ => return None,
        }
    }
    None
}
