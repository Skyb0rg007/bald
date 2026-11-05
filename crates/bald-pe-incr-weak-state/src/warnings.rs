//! Replaying only authenticated, unchanged private weak-duplicate diagnostics.
use crate::{GroupInfo, Roots, facts::Owner};
use bald_input_cache_state::CacheRead;
use bald_pe_incr_state::state::{State, name_key};
use bald_relink_reuse::Session;
use bald_relink_state_map::Tree;
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) fn same_targets(old: &Owner, new: &Owner) -> bool {
    if old.declarations.len() != new.declarations.len() {
        return false;
    }
    let rows = || old.declarations.iter().zip(&new.declarations);
    if rows().any(|(a, b)| a.key != b.key || a.candidate.public != b.candidate.public) {
        return false;
    }
    if rows().all(|(a, b)| a.candidate.target == b.candidate.target) {
        return true;
    }
    let (mut before, mut after) = (FxHashMap::default(), FxHashMap::default());
    rows().enumerate().all(|(i, (a, b))| {
        a.candidate.public
            || before.entry((a.key, a.candidate.target)).or_insert(i)
                == after.entry((b.key, b.candidate.target)).or_insert(i)
    })
}

/// No strings are regenerated: this proves that the old duplicate event's
/// private target identity partition and public competitors are unchanged.
pub fn unchanged<'a>(
    cache: CacheRead<'_>,
    state: &State<'_>,
    changed: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    warnings: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Option<()> {
    if state.revision == [0; 16] || cache.loaded()?.code_root != state.revision {
        return None;
    }
    let session = Session::open_proven(cache, "pe")?;
    let roots = Roots::open(&session, state.binding_root)?;
    let owners = Tree::new(&session, roots.owners)?;
    let groups = Tree::new(&session, roots.groups)?;
    let objects: FxHashMap<_, _> = state.objects.iter().enumerate().map(|(i, o)| (o.name.as_str(), i)).collect();
    if objects.len() != state.objects.len() {
        return None;
    }
    let mut declarations = FxHashMap::<usize, FxHashSet<u128>>::default();
    for (name, data) in changed {
        let oi = *objects.get(name)?;
        let old = Owner::decode(&owners.get(oi as u128)??)?;
        let object = bald_coff::CoffObject::parse(name, data).ok()?;
        let new = Owner::parse(&object, oi.try_into().ok()?, old.rank)?;
        if old.digest != state.objects[oi].digest
            || old.fixed != new.fixed
            || old.public != new.public
            || !same_targets(&old, &new)
        {
            return None;
        }
        declarations.insert(oi, old.declarations.iter().map(|row| row.key).collect());
    }
    let mut any = false;
    for (symbol, file) in warnings {
        any = true;
        let key = name_key(symbol.as_bytes());
        let group = GroupInfo::decode(&groups.get(key)??)?;
        if group.strong
            || group.name != symbol.as_bytes()
            || !bald_pe_incr_weak_frontier::Group::open(&session, group.root)?.is_last()
        {
            return None;
        }
        let oi = *objects.get(file)?;
        if let std::collections::hash_map::Entry::Vacant(entry) = declarations.entry(oi) {
            let owner = Owner::decode(&owners.get(oi as u128)??)?;
            if owner.digest != state.objects[oi].digest {
                return None;
            }
            entry.insert(owner.declarations.iter().map(|row| row.key).collect());
        }
        if !declarations[&oi].contains(&key) {
            return None;
        }
    }
    any.then_some(())
}

#[cfg(test)]
mod tests {
    use super::same_targets;
    use crate::facts::Owner;
    fn object(targets: [u32; 2], value: u32) -> Vec<u8> {
        let mut bytes = vec![0; 20];
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&20u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&6u32.to_le_bytes());
        for _ in 0..2 {
            let mut target = [0; 18];
            target[0] = b't';
            target[8..12].copy_from_slice(&value.to_le_bytes());
            target[12..14].copy_from_slice(&(-1i16).to_le_bytes());
            target[16] = 3;
            bytes.extend_from_slice(&target);
        }
        for target in targets {
            let mut alias = [0; 18];
            alias[0] = b'w';
            alias[16] = 105;
            alias[17] = 1;
            bytes.extend_from_slice(&alias);
            let mut aux = [0; 18];
            aux[..4].copy_from_slice(&target.to_le_bytes());
            aux[4..8].copy_from_slice(&3u32.to_le_bytes());
            bytes.extend_from_slice(&aux);
        }
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes
    }
    #[test]
    fn private_same_name_same_value_targets_cannot_split_or_coalesce() {
        let parse = |bytes: &[u8]| {
            let object = bald_coff::CoffObject::parse("owner", bytes).unwrap();
            Owner::parse(&object, 0, 0).unwrap()
        };
        let shared = parse(&object([0, 0], 7));
        let split = parse(&object([0, 1], 7));
        assert_eq!(shared.fixed, split.fixed, "old fixed guard deliberately masks target ordinals");
        assert!(!same_targets(&shared, &split));
        assert!(!same_targets(&split, &shared));
        assert!(same_targets(&shared, &parse(&object([1, 1], 13))));
        assert!(same_targets(&split, &parse(&object([1, 0], 13))));
    }
}
