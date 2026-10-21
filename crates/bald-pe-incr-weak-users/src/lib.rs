//! Materialized weak uses, separate from declarations used by archive selection.
#![forbid(unsafe_code)]
use bald_cache_codec::{Cursor, write_usize};
use bald_coff::CoffObject;
use bald_pe_incr_state::state::name_key;
use bald_relink_frontier::{Frontier, initial as frontier};
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, initial};
use std::collections::{BTreeMap, BTreeSet};
type Id = [u8; 16];
/// Conservative numeric uses include debug relocations and implicit metadata
/// symbol indices. A declaration alone cannot require a numeric rewrite.
pub fn referenced(object: &CoffObject<'_>) -> Option<BTreeSet<u128>> {
    let mut keys = BTreeSet::new();
    let mut add = |index: usize| -> Option<()> {
        let symbol = object.symbols.get(index)?;
        if symbol.storage_class == 0 {
            return None;
        }
        if bald_pe_incr_refs::policy::refers(object, symbol) {
            keys.insert(name_key(object.symbol_name(symbol)));
        }
        Some(())
    };
    for (si, section) in object.sections.iter().enumerate() {
        for reloc in object.relocs(si) {
            add(reloc.symbol.index())?;
        }
        if [
            b".gfids$y".as_slice(),
            b".giats$y",
            b".gljmp$y",
            b".gehcont$y",
            b".sxdata",
        ]
        .contains(&object.section_name_at(si))
        {
            let bytes = object.section_data(section);
            if !bytes.len().is_multiple_of(4) {
                return None;
            }
            for word in bytes.as_chunks::<4>().0 {
                add(u32::from_le_bytes(*word) as usize)?;
            }
        }
    }
    Some(keys)
}
fn encode(keys: &BTreeSet<u128>) -> Vec<u8> {
    let mut out = Vec::new();
    write_usize(&mut out, keys.len());
    for key in keys {
        out.extend_from_slice(&key.to_le_bytes());
    }
    out
}
fn decode(bytes: &[u8]) -> Option<BTreeSet<u128>> {
    let mut cursor = Cursor::new(bytes);
    let keys = cursor.list(16, |c| Some(u128::from_le_bytes(c.array::<16>()?)))?;
    if !cursor.is_done() || keys.windows(2).any(|p| p[0] >= p[1]) {
        return None;
    }
    Some(keys.into_iter().collect())
}
/// Cold-only walk: every managed name has explicit coverage, including zero users.
pub fn record(
    session: &Session,
    objects: &[CoffObject<'_>],
    managed: &BTreeSet<u128>,
) -> Option<(Id, Id)> {
    let mut users: BTreeMap<_, BTreeMap<_, _>> =
        managed.iter().map(|&key| (key, BTreeMap::new())).collect();
    let mut owners = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        let keys: BTreeSet<_> = referenced(object)?.intersection(managed).copied().collect();
        for key in &keys {
            users.get_mut(key)?.insert(oi as u128, vec![1]);
        }
        owners.push((oi as u128, encode(&keys)));
    }
    let users = users
        .into_iter()
        .map(|(key, owners)| {
            Some((
                key,
                frontier(session, owners.into_iter().collect())?.to_vec(),
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    Some((initial(session, users)?, initial(session, owners)?))
}
pub fn users(session: &Session, directory: Id, key: u128) -> Option<Vec<u32>> {
    let directory = Tree::new(session, directory)?;
    let root = directory.get(key)??.as_ref().try_into().ok()?;
    Frontier::new(session, root)?
        .rows()?
        .into_iter()
        .map(|(oi, value)| {
            (value.as_ref() == [1]).then_some(())?;
            u32::try_from(oi).ok()
        })
        .collect()
}
/// Retire exact old owner edges before adding current ones. No provider scan.
pub fn update(
    session: &Session,
    directory: Id,
    owner_root: Id,
    groups: Id,
    objects: &[(usize, CoffObject<'_>)],
    old_count: usize,
) -> Option<(Id, Id)> {
    let mut directory = Tree::new(session, directory)?;
    let mut owners = Tree::new(session, owner_root)?;
    let groups = Tree::new(session, groups)?;
    let mut changes = BTreeMap::<u128, Vec<(u128, bool)>>::new();
    for (oi, object) in objects {
        let previous = match owners.get(*oi as u128)? {
            Some(bytes) => decode(&bytes)?,
            None if *oi >= old_count => BTreeSet::new(),
            None => return None,
        };
        let mut current = BTreeSet::new();
        for key in referenced(object)? {
            if groups.get(key)?.is_some() {
                current.insert(key);
            }
        }
        for key in previous.difference(&current) {
            changes.entry(*key).or_default().push((*oi as u128, false));
        }
        for key in current.difference(&previous) {
            changes.entry(*key).or_default().push((*oi as u128, true));
        }
        owners.set(*oi as u128, Some(&encode(&current)))?;
    }
    for (key, changes) in changes {
        let root = directory.get(key)??.as_ref().try_into().ok()?;
        let mut users = Frontier::new(session, root)?;
        for (oi, add) in changes {
            let old = users.get(oi)?;
            if (!add && old.as_deref() != Some(&[1])) || (add && old.is_some()) {
                return None;
            }
            users.set(oi, add.then_some(&[1][..]))?;
        }
        directory.set(key, Some(&users.root()))?;
    }
    Some((directory.root(), owners.root()))
}
