//! Authoritative target state and sparse overrides of immutable owner snapshots.
#![forbid(unsafe_code)]
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, empty};
use std::collections::BTreeMap;
pub const COVERAGE_KEY: u128 = 3u128 << 64;
pub const COVERAGE: &[u8] = b"BCETREF3";
pub const OVERRIDES_KEY: u128 = 5u128 << 64;
pub fn key(offset: u64) -> u128 {
    (4u128 << 64) | u128::from(offset)
}
fn owner_key(owner: u32, offset: u64) -> u128 {
    (u128::from(owner) << 64) | u128::from(offset)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub count: u64,
    pub hard: bool,
    pub raw: bool,
}
impl Target {
    pub fn rewritten(self) -> bool {
        self.raw && !self.hard && self.count == 0
    }
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(9);
        self.append(&mut bytes);
        bytes
    }
    fn append(self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.count.to_le_bytes());
        bytes.push(u8::from(self.hard) | (u8::from(self.raw) << 1));
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 9 || bytes[8] & !3 != 0 {
            return None;
        }
        Some(Self {
            count: u64::from_le_bytes(bytes[..8].try_into().ok()?),
            hard: bytes[8] & 1 != 0,
            raw: bytes[8] & 2 != 0,
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub current: Target,
    pub baseline: Target,
    pub owners: Vec<u32>,
}
impl Record {
    pub fn encode(&self) -> Option<Vec<u8>> {
        Self::encode_parts(self.current, self.baseline, &self.owners)
    }
    /// Encode borrowed owners without allocating an intermediate owner vector.
    pub fn encode_parts(current: Target, baseline: Target, owners: &[u32]) -> Option<Vec<u8>> {
        if owners.windows(2).any(|p| p[0] >= p[1]) {
            return None;
        }
        let count = u32::try_from(owners.len()).ok()?;
        let different = baseline != current;
        let capacity = 14usize
            .checked_add(usize::from(different) * 9)?
            .checked_add(owners.len().checked_mul(4)?)?;
        let mut bytes = Vec::with_capacity(capacity);
        current.append(&mut bytes);
        bytes.push(u8::from(different));
        if different {
            baseline.append(&mut bytes);
        }
        bytes.extend_from_slice(&count.to_le_bytes());
        for owner in owners {
            bytes.extend_from_slice(&owner.to_le_bytes());
        }
        Some(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let current = Target::decode(bytes.get(..9)?)?;
        let (baseline, at) = match bytes.get(9)? {
            0 => (current, 10),
            1 => (Target::decode(bytes.get(10..19)?)?, 19),
            _ => return None,
        };
        let count = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        let body = bytes.get(at + 4..)?;
        if body.len() != count.checked_mul(4)? {
            return None;
        }
        let owners: Vec<_> = body
            .as_chunks::<4>()
            .0
            .iter()
            .map(|v| u32::from_le_bytes(*v))
            .collect();
        if owners.windows(2).any(|p| p[0] >= p[1]) {
            return None;
        }
        Some(Self {
            current,
            baseline,
            owners,
        })
    }
}
pub struct Overrides<'a> {
    tree: Tree<'a>,
    original: [u8; 16],
}
impl<'a> Overrides<'a> {
    pub fn open(session: &'a Session, main: &Tree<'_>) -> Option<Self> {
        let original = main.get(OVERRIDES_KEY)??.as_ref().try_into().ok()?;
        Some(Self {
            tree: Tree::new(session, original)?,
            original,
        })
    }
    /// Only changed target facts are read. The empty overlay proves all of an
    /// owner's cold snapshots current without opening its global target pages.
    pub fn range(&self, owner: u32, low: u64, high: u64) -> Option<BTreeMap<u64, Target>> {
        self.tree
            .range(owner_key(owner, low), owner_key(owner, high))?
            .into_iter()
            .map(|(key, bytes)| Some((key as u64, Target::decode(&bytes)?)))
            .collect()
    }
    pub fn set(&mut self, main: &mut Tree<'_>, offset: u64, current: Target) -> Option<()> {
        let mut record = Record::decode(&main.get(key(offset))??)?;
        if record.current == current {
            return Some(());
        }
        for &owner in &record.owners {
            let at = owner_key(owner, offset);
            if current == record.baseline {
                if self.tree.get(at)?.is_some() {
                    self.tree.set(at, None)?;
                }
            } else {
                self.tree.set(at, Some(&current.encode()))?;
            }
        }
        record.current = current;
        main.set(key(offset), Some(&record.encode()?))
    }
    pub fn finish(self, main: &mut Tree<'_>) -> Option<()> {
        if self.tree.root() != self.original {
            main.set(OVERRIDES_KEY, Some(&self.tree.root()))?;
        }
        Some(())
    }
}
pub fn empty_overrides() -> Vec<u8> {
    empty().to_vec()
}
