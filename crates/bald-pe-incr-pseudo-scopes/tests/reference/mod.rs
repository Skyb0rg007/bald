use bald_pe_incr_pseudo_scopes::View;
use std::collections::{BTreeMap, BTreeSet};
const OWNER: usize = 28;
const NAME: usize = 40;
fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}
pub fn record(count: u32, scopes: BTreeMap<u32, Vec<u128>>) -> Option<Vec<u8>> {
    let mut owners = Vec::new();
    let mut keys = BTreeMap::<u128, BTreeSet<u32>>::new();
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
        for id in scope {
            names.extend_from_slice(&id.to_le_bytes());
            keys.entry(id).or_default().insert(owner);
        }
        owners.extend_from_slice(&hash(&names[first..]));
    }
    let mut directory = Vec::new();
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
    let mut out = Vec::new();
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
