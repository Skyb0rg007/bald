//! An immutable initial directory plus a persistent sparse overlay.
//! The main cache commits the current root. Missing publication cannot make an
//! old row look current, even after an input reverts to earlier bytes.
use bald_cache_codec::{Cursor, write_usize};
use bald_relink_reuse::{Key, Session};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
mod pages;
#[cfg(test)]
mod tests;
type Id = [u8; 16];
fn id(bytes: &[u8]) -> Id {
    let mut key = Key::default();
    key.bytes(b"bald-sparse-state-v1");
    key.bytes(bytes);
    key.finish()
}
pub fn empty() -> Id {
    // This sentinel is independent of the session and generation.
    static EMPTY: LazyLock<Id> = LazyLock::new(|| id(&[0]));
    *EMPTY
}
fn word(bytes: &[u8], at: usize) -> Option<u128> {
    Some(u128::from_le_bytes(
        bytes.get(at..at.checked_add(16)?)?.try_into().ok()?,
    ))
}
fn side(key: u128, bit: u8) -> bool {
    key & (1u128 << (127 - bit)) != 0
}
fn prefix(key: u128, bit: u8) -> u128 {
    if bit == 0 {
        0
    } else {
        key & (u128::MAX << (128 - bit))
    }
}

/// Full links publish compact flat pages, without building a tree node
/// or a separate allocation for every unmodified contribution.
pub fn initial(session: &Session, mut items: Vec<(u128, Vec<u8>)>) -> Option<Id> {
    if items.is_empty() {
        return Some(empty());
    }
    items.sort_unstable_by_key(|item| item.0);
    if items.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return None;
    }
    let total = items
        .iter()
        .try_fold(0usize, |n, (_, v)| n.checked_add(v.len()))?;
    if total
        .checked_add(items.len().checked_mul(32)?)?
        .checked_add(17)?
        > pages::SIZE
    {
        return pages::initial(session, items);
    }
    flat(session, items, total)
}
fn flat(session: &Session, items: Vec<(u128, Vec<u8>)>, total: usize) -> Option<Id> {
    let rows = items.len().checked_mul(32)?;
    let mut bytes = Vec::with_capacity(17usize.checked_add(rows)?.checked_add(total)?);
    bytes.push(1);
    write_usize(&mut bytes, rows);
    let mut offset = 0usize;
    for (key, value) in &items {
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
        bytes.extend_from_slice(&value);
    }
    let key = id(&bytes);
    session.record_owned(key, bytes);
    Some(key)
}

pub struct Tree<'a> {
    session: &'a Session,
    root: Id,
    staged: BTreeMap<Id, Arc<[u8]>>,
    verified: RefCell<BTreeMap<Id, Arc<[u8]>>>,
}
impl<'a> Tree<'a> {
    pub fn new(session: &'a Session, root: Id) -> Option<Self> {
        if root == [0; 16] {
            return None;
        }
        let tree = Self {
            session,
            root,
            staged: BTreeMap::new(),
            verified: RefCell::default(),
        };
        tree.roots()?;
        Some(tree)
    }
    pub fn root(&self) -> Id {
        self.root
    }
    fn load(&self, key: Id) -> Option<Arc<[u8]>> {
        if let Some(bytes) = self
            .staged
            .get(&key)
            .cloned()
            .or_else(|| self.verified.borrow().get(&key).cloned())
        {
            return Some(bytes);
        }
        let bytes = self.session.retained(key)?;
        if id(&bytes) != key {
            return None;
        }
        self.verified.borrow_mut().insert(key, bytes.clone());
        Some(bytes)
    }

    fn store(&mut self, bytes: Vec<u8>) -> Id {
        let key = id(&bytes);
        let bytes: Arc<[u8]> = Arc::from(bytes);
        self.session.record_shared(key, bytes.clone());
        self.staged.insert(key, bytes);
        key
    }
    fn roots(&self) -> Option<(Id, Id)> {
        if self.root == empty() {
            return Some((empty(), empty()));
        }
        let bytes = self.load(self.root)?;
        match bytes.first()? {
            1 => {
                Base::new(&bytes)?;
                Some((self.root, empty()))
            }
            6 => {
                pages::Index::new(&bytes)?;
                Some((self.root, empty()))
            }
            2 if bytes.len() == 33 => {
                Some((bytes[1..17].try_into().ok()?, bytes[17..].try_into().ok()?))
            }
            _ => None,
        }
    }
    fn leaf(&self, mut root: Id, key: u128) -> Option<Option<Option<Id>>> {
        let mut previous = None;
        for _ in 0..129 {
            if root == empty() {
                return Some(None);
            }
            let bytes = self.load(root)?;
            match Node::new(&bytes)? {
                Node::Leaf { key: found, value } => return Some((found == key).then_some(value)),
                Node::Branch {
                    representative,
                    bit,
                    left,
                    right,
                } => {
                    if previous.is_some_and(|old| old >= bit) {
                        return None;
                    }
                    if prefix(key, bit) != prefix(representative, bit) {
                        return Some(None);
                    }
                    previous = Some(bit);
                    root = if side(key, bit) { right } else { left };
                }
            }
        }
        None
    }
    pub fn get(&self, key: u128) -> Option<Option<Arc<[u8]>>> {
        let (base, delta) = self.roots()?;
        if let Some(value) = self.leaf(delta, key)? {
            return Some(match value {
                Some(key) => Some(self.load(key)?),
                None => None,
            });
        }
        if base == empty() {
            return Some(None);
        }
        self.base_get(base, key)
    }
    pub fn set(&mut self, key: u128, value: Option<&[u8]>) -> Option<()> {
        if self.get(key)?.as_deref() == value {
            return Some(());
        }
        let (base, delta) = self.roots()?;
        let value = match value {
            Some(bytes) if !bytes.is_empty() => Some(self.store(bytes.to_vec())),
            Some(_) => return None,
            None => None,
        };
        let delta = self.insert(delta, key, value, 0)?;
        let mut overlay = vec![2];
        overlay.extend_from_slice(&base);
        overlay.extend_from_slice(&delta);
        self.root = self.store(overlay);
        Some(())
    }
    fn insert(&mut self, root: Id, key: u128, value: Option<Id>, depth: u16) -> Option<Id> {
        if depth > 128 {
            return None;
        }
        let leaf = |this: &mut Self| {
            let mut bytes = vec![3, u8::from(value.is_some())];
            bytes.extend_from_slice(&key.to_le_bytes());
            bytes.extend_from_slice(&value.unwrap_or([0; 16]));
            this.store(bytes)
        };
        if root == empty() {
            return Some(leaf(self));
        }
        let bytes = self.load(root)?;
        let node = Node::new(&bytes)?;
        let representative = match node {
            Node::Leaf { key, .. } => key,
            Node::Branch { representative, .. } => representative,
        };
        let divergent = (key ^ representative).leading_zeros();
        let boundary = match node {
            Node::Leaf { .. } => 128,
            Node::Branch { bit, .. } => u32::from(bit),
        };
        if divergent < boundary {
            let other = leaf(self);
            let bit = u8::try_from(divergent).ok()?;
            let (left, right) = if side(key, bit) {
                (root, other)
            } else {
                (other, root)
            };
            return Some(self.branch(representative, bit, left, right));
        }
        match node {
            Node::Leaf { key: found, .. } if found == key => Some(leaf(self)),
            Node::Leaf { .. } => None,
            Node::Branch {
                representative,
                bit,
                mut left,
                mut right,
            } => {
                if side(key, bit) {
                    right = self.insert(right, key, value, depth + 1)?;
                } else {
                    left = self.insert(left, key, value, depth + 1)?;
                }
                Some(self.branch(representative, bit, left, right))
            }
        }
    }
    fn branch(&mut self, representative: u128, bit: u8, left: Id, right: Id) -> Id {
        let mut bytes = vec![4, bit];
        bytes.extend_from_slice(&representative.to_le_bytes());
        bytes.extend_from_slice(&left);
        bytes.extend_from_slice(&right);
        self.store(bytes)
    }
    /// Enumerate just one ordered key interval, overlaying updates/tombstones.
    pub fn range(&self, low: u128, high: u128) -> Option<Vec<(u128, Arc<[u8]>)>> {
        if low >= high {
            return Some(Vec::new());
        }
        let (base, delta) = self.roots()?;
        let mut items = BTreeMap::new();
        if base != empty() {
            self.base_range(base, low, high, &mut items, 0)?;
        }
        self.range_delta(delta, low, high, &mut items, 0)?;
        Some(items.into_iter().collect())
    }
    fn range_delta(
        &self,
        root: Id,
        low: u128,
        high: u128,
        out: &mut BTreeMap<u128, Arc<[u8]>>,
        depth: u16,
    ) -> Option<()> {
        if root == empty() {
            return Some(());
        }
        if depth > 128 {
            return None;
        }
        let bytes = self.load(root)?;
        match Node::new(&bytes)? {
            Node::Leaf { key, value } => {
                if low <= key && key < high {
                    match value {
                        Some(id) => {
                            out.insert(key, self.load(id)?);
                        }
                        None => {
                            out.remove(&key);
                        }
                    }
                }
            }
            Node::Branch {
                representative,
                bit,
                left,
                right,
            } => {
                let start = prefix(representative, bit);
                let end = start
                    | if bit == 0 {
                        u128::MAX
                    } else {
                        u128::MAX >> (bit)
                    };
                if start < high && low <= end {
                    self.range_delta(left, low, high, out, depth + 1)?;
                    self.range_delta(right, low, high, out, depth + 1)?;
                }
            }
        }
        Some(())
    }
}
struct Base<'a> {
    rows: &'a [[u8; 32]],
    data: &'a [u8],
}
impl<'a> Base<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        let mut c = Cursor::new(bytes.strip_prefix(&[1])?);
        let (rows, tail) = c.blob()?.as_chunks::<32>();
        let data = c.blob()?;
        (tail.is_empty() && c.is_done()).then_some(Self { rows, data })
    }
    fn key(row: &[u8; 32]) -> u128 {
        u128::from_le_bytes(row[..16].try_into().expect("fixed row"))
    }
    fn value(&self, row: &[u8; 32]) -> Option<&'a [u8]> {
        let start = usize::try_from(u64::from_le_bytes(row[16..24].try_into().ok()?)).ok()?;
        let len = usize::try_from(u64::from_le_bytes(row[24..].try_into().ok()?)).ok()?;
        self.data.get(start..start.checked_add(len)?)
    }
    fn get(&self, key: u128) -> Option<Option<&'a [u8]>> {
        let at = self.rows.partition_point(|row| Self::key(row) < key);
        let Some(row) = self.rows.get(at).filter(|row| Self::key(row) == key) else {
            return Some(None);
        };
        Some(Some(self.value(row)?))
    }
}
#[derive(Clone, Copy)]
enum Node {
    Leaf {
        key: u128,
        value: Option<Id>,
    },
    Branch {
        representative: u128,
        bit: u8,
        left: Id,
        right: Id,
    },
}
impl Node {
    fn new(bytes: &[u8]) -> Option<Self> {
        match bytes.first()? {
            3 if bytes.len() == 34 && bytes[1] <= 1 => Some(Self::Leaf {
                key: word(bytes, 2)?,
                value: if bytes[1] == 0 {
                    None
                } else {
                    Some(bytes[18..].try_into().ok()?)
                },
            }),
            4 if bytes.len() == 50 && bytes[1] < 128 => Some(Self::Branch {
                bit: bytes[1],
                representative: word(bytes, 2)?,
                left: bytes[18..34].try_into().ok()?,
                right: bytes[34..].try_into().ok()?,
            }),
            _ => None,
        }
    }
}
