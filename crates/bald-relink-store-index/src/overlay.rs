//! A current Patricia overlay, without chains of previous generations.
use crate::types::{Key, Location};
use std::sync::Arc;
const MAGIC: &[u8; 8] = b"BRSOV005";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lookup {
    Unchanged,
    Deleted,
    Value(Location),
}
#[derive(Clone, Copy)]
enum Node {
    Leaf(Key, Option<Location>),
    Branch {
        prefix: u128,
        bit: u8,
        left: Location,
        right: Location,
    },
}
fn number(key: Key) -> u128 {
    u128::from_be_bytes(key)
}
fn prefix(key: u128, bit: u8) -> u128 {
    if bit == 0 {
        0
    } else {
        key & (u128::MAX << (128 - bit))
    }
}
fn side(key: u128, bit: u8) -> bool {
    key & (1 << (127 - bit)) != 0
}
#[derive(Clone, Copy)]
struct Parent {
    prefix: u128,
    bit: u8,
    right: bool,
}
fn belongs(key: u128, parent: Option<Parent>) -> bool {
    parent.is_none_or(|p| prefix(key, p.bit) == p.prefix && side(key, p.bit) == p.right)
}
impl Node {
    fn representative(&self) -> u128 {
        match *self {
            Self::Leaf(key, _) => number(key),
            Self::Branch { prefix, .. } => prefix,
        }
    }
    fn read(
        location: Location,
        end: usize,
        parent: Option<Parent>,
        load: &mut impl FnMut(Location) -> Option<Arc<[u8]>>,
    ) -> Option<Self> {
        if !matches!(location.len, 72 | 104) || location.end()? > end {
            return None;
        }
        let bytes = load(location)?;
        if location != Location::new(location.offset, &bytes) || bytes.get(..8)? != MAGIC {
            return None;
        }
        let word = |at| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
        let node = match (word(8)?, bytes.len()) {
            (0, 72) => {
                let key = bytes[16..32].try_into().ok()?;
                let value = match word(32)? {
                    0 if bytes[40..72] == [0; 32] => None,
                    1 => {
                        let value = Location::decode(&bytes[40..72])?;
                        if value.len == 0 || value.end()? > location.offset {
                            return None;
                        }
                        Some(value)
                    }
                    _ => return None,
                };
                Self::Leaf(key, value)
            }
            (1, 104) => {
                let p = u128::from_be_bytes(bytes[16..32].try_into().ok()?);
                let bit = u8::try_from(word(32)?).ok()?;
                if bit >= 128 || prefix(p, bit) != p || parent.is_some_and(|old| old.bit >= bit) {
                    return None;
                }
                let left = Location::decode(&bytes[40..72])?;
                let right = Location::decode(&bytes[72..104])?;
                for child in [left, right] {
                    if !matches!(child.len, 72 | 104) || child.end()? > location.offset {
                        return None;
                    }
                }
                Self::Branch {
                    prefix: p,
                    bit,
                    left,
                    right,
                }
            }
            _ => return None,
        };
        belongs(node.representative(), parent).then_some(node)
    }
    fn write(
        self,
        end: usize,
        put: &mut impl FnMut(&[u8]) -> Option<Location>,
    ) -> Option<Location> {
        let mut bytes = Vec::with_capacity(104);
        bytes.extend_from_slice(MAGIC);
        let latest = match self {
            Self::Leaf(key, value) => {
                bytes.extend_from_slice(&0u64.to_le_bytes());
                bytes.extend_from_slice(&key);
                bytes.extend_from_slice(&u64::from(value.is_some()).to_le_bytes());
                if let Some(value) = value {
                    if value.len == 0 {
                        return None;
                    }
                    value.encode(&mut bytes);
                    value.end()?
                } else {
                    bytes.extend_from_slice(&[0; 32]);
                    0
                }
            }
            Self::Branch {
                prefix,
                bit,
                left,
                right,
            } => {
                bytes.extend_from_slice(&1u64.to_le_bytes());
                bytes.extend_from_slice(&prefix.to_be_bytes());
                bytes.extend_from_slice(&u64::from(bit).to_le_bytes());
                left.encode(&mut bytes);
                right.encode(&mut bytes);
                left.end()?.max(right.end()?)
            }
        };
        let location = put(&bytes)?;
        (location.offset >= end
            && latest <= location.offset
            && location == Location::new(location.offset, &bytes))
        .then_some(location)
    }
}

pub fn get(
    root: Option<Location>,
    key: Key,
    end: usize,
    mut load: impl FnMut(Location) -> Option<Arc<[u8]>>,
) -> Option<Lookup> {
    let Some(mut root) = root else {
        return Some(Lookup::Unchanged);
    };
    let mut parent = None;
    for _ in 0..=128 {
        match Node::read(root, end, parent, &mut load)? {
            Node::Leaf(found, value) => {
                return Some(if found != key {
                    Lookup::Unchanged
                } else {
                    value.map_or(Lookup::Deleted, Lookup::Value)
                });
            }
            Node::Branch {
                prefix: p,
                bit,
                left,
                right,
            } => {
                if prefix(number(key), bit) != p {
                    return Some(Lookup::Unchanged);
                }
                let direction = side(number(key), bit);
                parent = Some(Parent {
                    prefix: p,
                    bit,
                    right: direction,
                });
                root = if direction { right } else { left };
            }
        }
    }
    None
}

/// Update a sorted unique batch, writing each affected subtree once.
/// `end` includes all payloads, before any new overlay nodes are emitted.
pub fn apply(
    root: Option<Location>,
    updates: &[(Key, Option<Location>)],
    end: usize,
    mut load: impl FnMut(Location) -> Option<Arc<[u8]>>,
    mut put: impl FnMut(&[u8]) -> Option<Location>,
) -> Option<Option<Location>> {
    if updates.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return None;
    }
    for (_, value) in updates {
        if let Some(value) = value
            && (value.len == 0 || value.end()? > end)
        {
            return None;
        }
    }
    fn edit(
        root: Option<Location>,
        updates: &[(Key, Option<Location>)],
        end: usize,
        parent: Option<Parent>,
        load: &mut impl FnMut(Location) -> Option<Arc<[u8]>>,
        put: &mut impl FnMut(&[u8]) -> Option<Location>,
    ) -> Option<Option<Location>> {
        if updates.is_empty() {
            return Some(root);
        }
        let (first, last) = (number(updates.first()?.0), number(updates.last()?.0));
        if !belongs(first, parent) || !belongs(last, parent) {
            return None;
        }
        let old = if let Some(root) = root {
            Some(Node::read(root, end, parent, load)?)
        } else {
            None
        };
        if old.is_none() && updates.len() == 1 {
            return Some(Some(
                Node::Leaf(updates[0].0, updates[0].1).write(end, put)?,
            ));
        }
        let representative = old.as_ref().map_or(first, Node::representative);
        let common = (first.min(representative) ^ last.max(representative)).leading_zeros();
        let old_bit = match old {
            Some(Node::Branch { bit, .. }) => u32::from(bit),
            _ => 128,
        };
        let split = common.min(old_bit);
        if split == 128 {
            let Some(Node::Leaf(key, prior)) = old else {
                return None;
            };
            if updates.len() != 1 || updates[0].0 != key {
                return None;
            }
            return Some(if prior == updates[0].1 {
                root
            } else {
                Some(Node::Leaf(key, updates[0].1).write(end, put)?)
            });
        }
        let bit = u8::try_from(split).ok()?;
        if parent.is_some_and(|parent| parent.bit >= bit) {
            return None;
        }
        let p = prefix(first.min(representative), bit);
        let (left, right) = match old {
            Some(Node::Branch {
                bit: old,
                left,
                right,
                ..
            }) if old == bit => (Some(left), Some(right)),
            Some(_) if side(representative, bit) => (None, root),
            Some(_) => (root, None),
            None => (None, None),
        };
        let at = updates.partition_point(|(key, _)| !side(number(*key), bit));
        let new_left = edit(
            left,
            &updates[..at],
            end,
            Some(Parent {
                prefix: p,
                bit,
                right: false,
            }),
            load,
            put,
        )??;
        let new_right = edit(
            right,
            &updates[at..],
            end,
            Some(Parent {
                prefix: p,
                bit,
                right: true,
            }),
            load,
            put,
        )??;
        if matches!(old, Some(Node::Branch { bit: old, .. }) if old == bit)
            && left == Some(new_left)
            && right == Some(new_right)
        {
            return Some(root);
        }
        Some(Some(
            Node::Branch {
                prefix: p,
                bit,
                left: new_left,
                right: new_right,
            }
            .write(end, put)?,
        ))
    }
    edit(root, updates, end, None, &mut load, &mut put)
}

/// A single-key update shares the batch implementation and its prefix proof.
pub fn set(
    root: Option<Location>,
    key: Key,
    value: Option<Location>,
    end: usize,
    load: impl FnMut(Location) -> Option<Arc<[u8]>>,
    put: impl FnMut(&[u8]) -> Option<Location>,
) -> Option<Location> {
    apply(root, &[(key, value)], end, load, put)?
}

/// Full traversal is reserved for intentional compaction or capacity eviction.
/// Ordinary lookups and publications use the bounded get/set paths above.
pub fn visit(
    root: Option<Location>,
    end: usize,
    mut load: impl FnMut(Location) -> Option<Arc<[u8]>>,
    mut visit: impl FnMut(Key, Option<Location>) -> Option<()>,
) -> Option<()> {
    fn walk(
        root: Location,
        end: usize,
        parent: Option<Parent>,
        load: &mut impl FnMut(Location) -> Option<Arc<[u8]>>,
        visit: &mut impl FnMut(Key, Option<Location>) -> Option<()>,
    ) -> Option<()> {
        match Node::read(root, end, parent, load)? {
            Node::Leaf(key, value) => visit(key, value),
            Node::Branch {
                prefix,
                bit,
                left,
                right,
            } => {
                walk(
                    left,
                    end,
                    Some(Parent {
                        prefix,
                        bit,
                        right: false,
                    }),
                    load,
                    visit,
                )?;
                walk(
                    right,
                    end,
                    Some(Parent {
                        prefix,
                        bit,
                        right: true,
                    }),
                    load,
                    visit,
                )
            }
        }
    }
    if let Some(root) = root {
        walk(root, end, None, &mut load, &mut visit)?;
    }
    Some(())
}
