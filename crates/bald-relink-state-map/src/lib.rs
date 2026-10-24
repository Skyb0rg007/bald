//! An immutable initial directory plus a persistent sparse overlay.
//! The main cache commits the current root. Missing publication cannot make an
//! old row look current, even after an input reverts to earlier bytes.
mod base;
mod bounded;
mod pages;
#[cfg(test)]
mod tests;
use bald_relink_reuse::{Key, Session};
use base::{Base, Branch};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
type Id = [u8; 16];
fn id(bytes: &[u8]) -> Id {
    // Two length-delimited hashes always encode 48 bytes.
    let mut key = Key::with_capacity(48);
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

/// Full links publish a compact flat directory, without building a tree node
/// or a separate allocation for every unmodified contribution.
pub fn initial(session: &Session, items: Vec<(u128, Vec<u8>)>) -> Option<Id> {
    base::initial(session, items, pages::SIZE)
}

/// Small pages for directories read through narrow transformation frontiers.
pub fn initial_local(session: &Session, items: Vec<(u128, Vec<u8>)>) -> Option<Id> {
    base::initial(session, items, 4 << 10)
}

pub struct Tree<'a> {
    session: &'a Session,
    root: Id,
    staged: BTreeMap<Id, Arc<[u8]>>,
    verified: RefCell<BTreeMap<Id, Verified>>,
}
struct Verified {
    bytes: Arc<[u8]>,
    index: bool,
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
            .or_else(|| self.verified.borrow().get(&key).map(|v| v.bytes.clone()))
        {
            return Some(bytes);
        }
        let bytes = self
            .session
            .retained(key)
            .or_else(|| self.session.recorded(key))?;
        if id(&bytes) != key {
            return None;
        }
        self.verified.borrow_mut().insert(
            key,
            Verified {
                bytes: bytes.clone(),
                index: false,
            },
        );
        Some(bytes)
    }

    // Called only for bytes returned by load: content authentication and this
    // shape proof stay bound to the same retained immutable payload ID.
    fn index<'b>(&self, key: Id, bytes: &'b [u8]) -> Option<pages::Index<'b>> {
        if self.verified.borrow().get(&key).is_some_and(|v| v.index) {
            return pages::Index::view(bytes);
        }
        let index = pages::Index::new(bytes)?;
        if let Some(verified) = self.verified.borrow_mut().get_mut(&key) {
            verified.index = true;
        }
        Some(index)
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
                self.index(self.root, &bytes)?;
                Some((self.root, empty()))
            }
            5 => {
                Branch::new(&bytes)?;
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
        if let Some(value) = value
            && let Some(bytes) = self.load(self.root)
            && let Some(bytes) = base::replace(&bytes, key, value)
        {
            self.root = self.store(bytes);
            return Some(());
        }
        let (base, delta) = self.roots()?;
        let value = match value {
            Some(bytes) if !bytes.is_empty() => Some(self.store(bytes.to_vec())),
            Some(_) => return None,
            None => None,
        };
        let delta = self.insert(delta, key, value, 0)?;
        let mut overlay = Vec::with_capacity(33);
        overlay.push(2);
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
            let mut bytes = Vec::with_capacity(34);
            bytes.extend_from_slice(&[3, u8::from(value.is_some())]);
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
        let mut bytes = Vec::with_capacity(50);
        bytes.extend_from_slice(&[4, bit]);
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
        self.range_base(base, low, high, &mut items, 0)?;
        self.range_delta(delta, low, high, &mut items, 0)?;
        Some(items.into_iter().collect())
    }
    fn base_get(&self, mut root: Id, key: u128) -> Option<Option<Arc<[u8]>>> {
        let (mut lower, mut upper) = (None, None);
        for _ in 0..129 {
            if root == empty() {
                return Some(None);
            }
            let bytes = self.load(root)?;
            if bytes.first() == Some(&1) {
                return Some(Base::new(&bytes)?.get(key)?.map(Arc::from));
            }
            if bytes.first() == Some(&6) {
                let index = self.index(root, &bytes)?;
                let at = index
                    .0
                    .partition_point(|row| pages::Index::entry(row).1 < key);
                let Some(row) = index.0.get(at) else {
                    return Some(None);
                };
                let (first, _, child) = pages::Index::entry(row);
                if key < first {
                    return Some(None);
                }
                root = child;
                continue;
            }
            let branch = Branch::new(&bytes)?;
            if lower.is_some_and(|bound| branch.pivot <= bound)
                || upper.is_some_and(|bound| branch.pivot >= bound)
            {
                return None;
            }
            if key < branch.pivot {
                root = branch.left;
                upper = Some(branch.pivot);
            } else {
                root = branch.right;
                lower = Some(branch.pivot);
            }
        }
        None
    }
    fn range_base(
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
        if bytes.first() == Some(&6) {
            let index = self.index(root, &bytes)?;
            let first = index
                .0
                .partition_point(|row| pages::Index::entry(row).1 < low);
            for row in &index.0[first..] {
                let (start, _, child) = pages::Index::entry(row);
                if start >= high {
                    break;
                }
                self.range_base(child, low, high, out, depth + 1)?;
            }
            return Some(());
        }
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
            let branch = Branch::new(&bytes)?;
            if low < branch.pivot {
                self.range_base(branch.left, low, high, out, depth + 1)?;
            }
            if high > branch.pivot {
                self.range_base(branch.right, low, high, out, depth + 1)?;
            }
        }
        Some(())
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
