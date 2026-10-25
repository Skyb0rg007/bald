//! Exact owner/name edges for generated imports, including references with no sites.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
const OWNER: usize = 28;
const NAME: usize = 40;
fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn key(bytes: &[u8]) -> u128 {
    u128::from_le_bytes(bytes[..16].try_into().unwrap())
}
#[derive(Clone, Copy)]
pub struct View<'a> {
    bytes: &'a [u8],
    owners: usize,
    keys: usize,
    edges: usize,
}
impl<'a> View<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let owners = word(bytes, 4)? as usize;
        let keys = word(bytes, 8)? as usize;
        let edges = word(bytes, 12)? as usize;
        let v = Self {
            bytes,
            owners,
            keys,
            edges,
        };
        let owner_end = 16usize.checked_add(owners.checked_mul(OWNER)?)?;
        let keys_end = owner_end.checked_add(keys.checked_mul(NAME)?)?;
        let end = keys_end.checked_add(edges.checked_mul(20)?)?;
        if end != bytes.len() {
            return None;
        }
        let mut previous = None;
        let mut cursor = 0;
        for row in bytes[16..owner_end].as_chunks::<OWNER>().0 {
            let owner = word(row, 0)?;
            let count = word(row, 8)?;
            if owner >= v.count()
                || previous.is_some_and(|old| old >= owner)
                || word(row, 4)? != cursor
                || count == 0
            {
                return None;
            }
            cursor = cursor.checked_add(count)?;
            previous = Some(owner);
        }
        if cursor as usize != edges {
            return None;
        }
        let mut previous = None;
        let mut cursor = 0;
        for row in bytes[owner_end..keys_end].as_chunks::<NAME>().0 {
            let id = key(row);
            let count = word(row, 20)?;
            if previous.is_some_and(|old| old >= id) || word(row, 16)? != cursor || count == 0 {
                return None;
            }
            cursor = cursor.checked_add(count)?;
            previous = Some(id);
        }
        (cursor as usize == edges).then_some(v)
    }
    /// The outer ledger authenticates directory coordinates and per-group
    /// hashes, without reading any unrelated source or user payload.
    pub fn authenticated_len(self) -> usize {
        16 + self.owners * OWNER + self.keys * NAME
    }
    pub fn count(self) -> u32 {
        word(self.bytes, 0).unwrap()
    }
    pub fn encoded(self) -> &'a [u8] {
        self.bytes
    }
    pub fn owner(self, owner: u32) -> Option<Vec<u128>> {
        if owner >= self.count() {
            return None;
        }
        let rows = self.bytes[16..16 + self.owners * OWNER]
            .as_chunks::<OWNER>()
            .0;
        let Ok(at) = rows.binary_search_by_key(&owner, |row| word(row, 0).unwrap()) else {
            return Some(Vec::new());
        };
        let row = &rows[at];
        let first = word(row, 4)? as usize;
        let count = word(row, 8)? as usize;
        let base = 16 + self.owners * OWNER + self.keys * NAME;
        let bytes = &self.bytes[base + first * 16..base + (first + count) * 16];
        if hash(bytes) != row[12..28] {
            return None;
        }
        let result: Vec<_> = bytes
            .as_chunks::<16>()
            .0
            .iter()
            .map(|row| key(row.as_slice()))
            .collect();
        result.windows(2).all(|p| p[0] < p[1]).then_some(result)
    }
    pub fn users(self, wanted: u128) -> Option<Vec<u32>> {
        let base = 16 + self.owners * OWNER;
        let rows = self.bytes[base..base + self.keys * NAME]
            .as_chunks::<NAME>()
            .0;
        let Ok(at) = rows.binary_search_by_key(&wanted, |row| key(row.as_slice())) else {
            return Some(Vec::new());
        };
        let row = &rows[at];
        let first = word(row, 16)? as usize;
        let count = word(row, 20)? as usize;
        let base = base + self.keys * NAME + self.edges * 16;
        let bytes = &self.bytes[base + first * 4..base + (first + count) * 4];
        if hash(bytes) != row[24..40] {
            return None;
        }
        let result: Vec<_> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|row| u32::from_le_bytes(*row))
            .collect();
        (result.iter().all(|&owner| owner < self.count()) && result.windows(2).all(|p| p[0] < p[1]))
            .then_some(result)
    }
    /// Changed owners replace their entire scope, including an empty scope.
    /// Untouched inputs are never opened to recover their edges.
    pub fn replace(self, count: u32, updates: &BTreeMap<u32, Vec<u128>>) -> Option<Vec<u8>> {
        if count < self.count() {
            return None;
        }
        let rows = self.bytes[16..16 + self.owners * OWNER]
            .as_chunks::<OWNER>()
            .0;
        let mut scopes = BTreeMap::new();
        for row in rows {
            let owner = word(row, 0)?;
            if !updates.contains_key(&owner) {
                scopes.insert(owner, self.owner(owner)?);
            }
        }
        scopes.extend(updates.iter().map(|(&owner, keys)| (owner, keys.clone())));
        record(count, scopes)
    }
}
pub fn record(count: u32, scopes: BTreeMap<u32, Vec<u128>>) -> Option<Vec<u8>> {
    let mut owners = Vec::new();
    let mut keys = BTreeMap::<u128, Vec<u32>>::new();
    let mut names = Vec::new();
    for (owner, mut scope) in scopes {
        if owner >= count {
            return None;
        }
        scope.sort_unstable();
        scope.dedup();
        if scope.is_empty() {
            continue;
        }
        for value in [
            owner,
            u32::try_from(names.len() / 16).ok()?,
            u32::try_from(scope.len()).ok()?,
        ] {
            owners.extend_from_slice(&value.to_le_bytes());
        }
        let first = names.len();
        // Owners arrive in map order; scope deduplication makes each user unique.
        for id in scope {
            names.extend_from_slice(&id.to_le_bytes());
            keys.entry(id)
                .and_modify(|users| users.push(owner))
                .or_insert_with(|| vec![owner]);
        }
        owners.extend_from_slice(&hash(&names[first..]));
    }
    let mut directory = Vec::with_capacity(keys.len().checked_mul(NAME)?);
    let mut users = Vec::new();
    for (id, objects) in keys {
        directory.extend_from_slice(&id.to_le_bytes());
        directory.extend_from_slice(&u32::try_from(users.len() / 4).ok()?.to_le_bytes());
        directory.extend_from_slice(&u32::try_from(objects.len()).ok()?.to_le_bytes());
        let first = users.len();
        for owner in objects {
            users.extend_from_slice(&owner.to_le_bytes());
        }
        directory.extend_from_slice(&hash(&users[first..]));
    }
    let size = owners
        .len()
        .checked_add(directory.len())?
        .checked_add(names.len())?
        .checked_add(users.len())?
        .checked_add(16)?;
    let mut out = Vec::with_capacity(size);
    for n in [
        count,
        u32::try_from(owners.len() / OWNER).ok()?,
        u32::try_from(directory.len() / NAME).ok()?,
        u32::try_from(names.len() / 16).ok()?,
    ] {
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend(owners);
    out.extend(directory);
    out.extend(names);
    out.extend(users);
    View::parse(&out)?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{View, record};
    use std::collections::BTreeMap;
    #[test]
    fn exact_users_survive_replacement_and_last_reference_retirement() {
        let bytes = record(
            5,
            BTreeMap::from([(0, vec![9, 4, 9]), (2, vec![9]), (3, vec![])]),
        )
        .unwrap();
        let v = View::parse(&bytes).unwrap();
        assert_eq!(v.owner(0), Some(vec![4, 9]));
        assert_eq!(v.users(9), Some(vec![0, 2]));
        assert_eq!(v.owner(4), Some(vec![]));
        assert!(v.owner(5).is_none());
        let bytes = v
            .replace(6, &BTreeMap::from([(0, vec![]), (2, vec![]), (5, vec![4])]))
            .unwrap();
        let v = View::parse(&bytes).unwrap();
        assert_eq!(v.users(9), Some(vec![]));
        assert_eq!(v.users(4), Some(vec![5]));
        assert_eq!(v.owner(0), Some(vec![]));
    }
    #[test]
    fn malformed_ranges_and_out_of_bounds_owners_are_rejected() {
        assert!(record(1, BTreeMap::from([(1, vec![3])])).is_none());
        let mut bytes = record(1, BTreeMap::from([(0, vec![3])])).unwrap();
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        assert!(View::parse(&bytes).is_none());
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes());
        bytes.pop();
        assert!(View::parse(&bytes).is_none());
    }
}

#[cfg(test)]
mod lazy_integrity {
    use super::{View, record};
    use std::collections::BTreeMap;
    #[test]
    fn payload_corruption_is_local_and_detected_when_that_group_is_used() {
        let mut bytes = record(3, BTreeMap::from([(0, vec![4]), (2, vec![9])])).unwrap();
        let prefix = View::parse(&bytes).unwrap().authenticated_len();
        bytes[prefix] ^= 1;
        let v = View::parse(&bytes).unwrap();
        assert!(v.owner(0).is_none());
        assert_eq!(v.owner(2), Some(vec![9]));
        let users = prefix + 2 * 16;
        bytes[users] ^= 1;
        let v = View::parse(&bytes).unwrap();
        assert!(v.users(4).is_none());
        assert_eq!(v.users(9), Some(vec![2]));
    }
}
