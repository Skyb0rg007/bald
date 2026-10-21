//! Paged persistent ordered frontiers. Deletion removes rows and collapses
//! empty branches, so minimum lookup never scans a history of tombstones.
#![forbid(unsafe_code)]
mod node;
use bald_relink_reuse::{Key, Session};
use node::{Node, branch, page};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;
type Id = [u8; 16];
const PAGE: usize = 64 << 10;
fn id(bytes: &[u8]) -> Id {
    let mut key = Key::default();
    key.bytes(b"bald-ordered-frontier-v1");
    key.bytes(bytes);
    key.finish()
}
pub fn empty() -> Id {
    id(&[0])
}
fn bit(key: u128, at: u8) -> bool {
    key & (1u128 << (127 - at)) != 0
}
fn prefix(key: u128, at: u8) -> u128 {
    if at == 0 {
        0
    } else {
        key & (u128::MAX << (128 - at))
    }
}
fn differing(a: u128, b: u128) -> Option<u8> {
    u8::try_from((a ^ b).leading_zeros())
        .ok()
        .filter(|&n| n < 128)
}
fn build(rows: &[(u128, Vec<u8>)], save: &mut impl FnMut(Vec<u8>) -> Id) -> Option<Id> {
    if rows.is_empty() {
        return Some(empty());
    }
    let size = rows
        .iter()
        .try_fold(5usize, |n, (_, v)| n.checked_add(24)?.checked_add(v.len()))?;
    if size <= PAGE || rows.len() == 1 {
        return Some(save(page(rows)?));
    }
    let at = differing(rows[0].0, rows.last()?.0)?;
    let middle = rows.partition_point(|r| !bit(r.0, at));
    let left = build(&rows[..middle], save)?;
    let right = build(&rows[middle..], save)?;
    Some(save(branch(at, rows[0].0, left, right)))
}
pub fn initial(session: &Session, mut rows: Vec<(u128, Vec<u8>)>) -> Option<Id> {
    rows.sort_unstable_by_key(|r| r.0);
    if rows.windows(2).any(|p| p[0].0 == p[1].0) || rows.iter().any(|r| r.1.is_empty()) {
        return None;
    }
    build(&rows, &mut |bytes| {
        let key = id(&bytes);
        session.record_owned(key, bytes);
        key
    })
}
pub struct Frontier<'a> {
    session: &'a Session,
    root: Id,
    staged: BTreeMap<Id, Arc<[u8]>>,
    verified: RefCell<BTreeMap<Id, Arc<[u8]>>>,
}
impl<'a> Frontier<'a> {
    pub fn new(session: &'a Session, root: Id) -> Option<Self> {
        if root == [0; 16] {
            return None;
        }
        let this = Self {
            session,
            root,
            staged: BTreeMap::new(),
            verified: RefCell::default(),
        };
        if root != empty() {
            Node::new(&this.load(root)?)?;
        }
        Some(this)
    }
    pub fn root(&self) -> Id {
        self.root
    }
    /// Enumerate one explicitly requested dependency frontier. This is used
    /// only when every current row represents an affected binding.
    pub fn rows(&self) -> Option<Vec<(u128, Arc<[u8]>)>> {
        let mut rows = Vec::new();
        self.collect(self.root, None, &mut rows)?;
        Some(rows)
    }
    fn collect(
        &self,
        root: Id,
        previous: Option<u8>,
        out: &mut Vec<(u128, Arc<[u8]>)>,
    ) -> Option<()> {
        if root == empty() {
            return Some(());
        }
        let bytes = self.load(root)?;
        match Node::new(&bytes)? {
            Node::Page(page) => {
                for (key, value) in page.rows()? {
                    if out.last().is_some_and(|row| row.0 >= key) {
                        return None;
                    }
                    out.push((key, Arc::from(value)));
                }
            }
            Node::Branch {
                at, left, right, ..
            } => {
                if previous.is_some_and(|old| old >= at) {
                    return None;
                }
                self.collect(left, Some(at), out)?;
                self.collect(right, Some(at), out)?;
            }
        }
        Some(())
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
    pub fn get(&self, key: u128) -> Option<Option<Arc<[u8]>>> {
        let mut root = self.root;
        let mut previous = None;
        for _ in 0..129 {
            if root == empty() {
                return Some(None);
            }
            let bytes = self.load(root)?;
            match Node::new(&bytes)? {
                Node::Page(page) => return Some(page.get(key)?.map(Arc::from)),
                Node::Branch {
                    at,
                    representative,
                    left,
                    right,
                } => {
                    if previous.is_some_and(|old| old >= at) {
                        return None;
                    }
                    if prefix(key, at) != prefix(representative, at) {
                        return Some(None);
                    }
                    root = if bit(key, at) { right } else { left };
                    previous = Some(at);
                }
            }
        }
        None
    }
    /// At most one branch per key bit and one page (64 KiB, or a single
    /// larger requested value), irrespective of
    /// how many earlier candidates have been retired in prior generations.
    pub fn first(&self) -> Option<Option<(u128, Arc<[u8]>)>> {
        let mut root = self.root;
        let mut previous = None;
        for _ in 0..129 {
            if root == empty() {
                return Some(None);
            }
            let bytes = self.load(root)?;
            match Node::new(&bytes)? {
                Node::Page(page) => {
                    let (key, value) = page.first()?;
                    return Some(Some((key, Arc::from(value))));
                }
                Node::Branch { at, left, .. } => {
                    if previous.is_some_and(|old| old >= at) {
                        return None;
                    }
                    root = left;
                    previous = Some(at);
                }
            }
        }
        None
    }
    pub fn set(&mut self, key: u128, value: Option<&[u8]>) -> Option<()> {
        if value.is_some_and(<[u8]>::is_empty) {
            return None;
        }
        if self.get(key)?.as_deref() == value {
            return Some(());
        }
        self.root = self.update(self.root, key, value, 0)?;
        Some(())
    }
    fn update(&mut self, root: Id, key: u128, value: Option<&[u8]>, depth: u16) -> Option<Id> {
        if depth > 128 {
            return None;
        }
        if root == empty() {
            return value.map_or(Some(root), |v| {
                Some(self.store(page(&[(key, v.to_vec())])?))
            });
        }
        let bytes = self.load(root)?;
        match Node::new(&bytes)? {
            Node::Page(p) => {
                let mut rows = p.rows()?;
                match rows.binary_search_by_key(&key, |r| r.0) {
                    Ok(i) => match value {
                        Some(v) => rows[i].1 = v.to_vec(),
                        None => {
                            rows.remove(i);
                        }
                    },
                    Err(i) => {
                        if let Some(v) = value {
                            rows.insert(i, (key, v.to_vec()));
                        }
                    }
                }
                build(&rows, &mut |b| self.store(b))
            }
            Node::Branch {
                at,
                representative,
                mut left,
                mut right,
            } => {
                if prefix(key, at) != prefix(representative, at) {
                    let Some(value) = value else {
                        return Some(root);
                    };
                    let fork = differing(key, representative)?;
                    if fork >= at {
                        return None;
                    }
                    let leaf = self.store(page(&[(key, value.to_vec())])?);
                    let (left, right) = if bit(key, fork) {
                        (root, leaf)
                    } else {
                        (leaf, root)
                    };
                    return Some(self.store(branch(fork, key, left, right)));
                }
                if bit(key, at) {
                    right = self.update(right, key, value, depth + 1)?;
                } else {
                    left = self.update(left, key, value, depth + 1)?;
                }
                if left == empty() {
                    return Some(right);
                }
                if right == empty() {
                    return Some(left);
                }
                Some(self.store(branch(at, representative, left, right)))
            }
        }
    }
}
