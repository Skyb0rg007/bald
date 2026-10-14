//! Whether another object still provides a COMDAT a changed object gave up.
//! The patch keeps the old copy in place for it (`place`), which only
//! stands for that other object's; with no other copy, a full link leaves
//! the name undefined.
use bald_coff::CoffObject;
use bald_pe_incr_state::state::State;
use rustc_hash::FxHashSet;

use crate::defined_keys;

/// Whether an object other than those giving `key` up defines it: one of
/// the patch's own, or one the patch leaves alone, read from its input.
pub fn provided(state: &State, objects: &[(usize, CoffObject<'_>)], key: u128) -> bool {
    if objects.iter().any(|(_, o)| defined_keys(o).contains(&key)) {
        return true;
    }
    let others = |index: &usize| !state.in_patch.contains(index);
    // The objects that refer to the name usually hold a copy themselves.
    let referrers: Vec<usize> = referrers(state, key).into_iter().filter(others).collect();
    if referrers.iter().any(|&index| defines(state, &[index], key)) {
        return true;
    }
    let rest: Vec<usize> = (0..state.objects.len())
        .filter(others)
        .filter(|index| !referrers.contains(index))
        .collect();
    defines(state, &rest, key)
}

/// The objects the link records as referring to `key`: the full link's
/// short lists (`State::referencers`) and the patches'.
fn referrers(state: &State, key: u128) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    if let Ok(at) = state.names.binary_search_by_key(&key, |entry| entry.0)
        && let Ok(i) = state
            .referencers
            .binary_search_by_key(&(at as u32), |r| r.0)
    {
        let start = state.referencers[i].1 as usize;
        let end = state
            .referencers
            .get(i + 1)
            .map_or(state.referencer_objects.len(), |next| next.1 as usize);
        out.extend(
            state.referencer_objects[start..end]
                .iter()
                .map(|&o| o as usize),
        );
    }
    let start = state.referenced.partition_point(|r| r.0 < key);
    out.extend(
        state.referenced[start..]
            .iter()
            .take_while(|r| r.0 == key)
            .map(|r| r.1 as usize),
    );
    out.retain(|&index| index < state.objects.len());
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether any of the objects defines `key`, each archive read once. An
/// input that cannot be read counts as not defining it.
fn defines(state: &State, indexes: &[usize], key: u128) -> bool {
    let has = |name: &str, data: &[u8]| {
        CoffObject::parse(name.to_owned(), data).is_ok_and(|o| defined_keys(&o).contains(&key))
    };
    let mut members: Vec<(&str, FxHashSet<&str>)> = Vec::new();
    for &index in indexes {
        let name = state.objects[index].name.as_str();
        let archive = state.archives.iter().find_map(|(path, _)| {
            name.strip_prefix(path.as_str())?
                .strip_prefix('(')?
                .strip_suffix(')')
                .map(|member| (path.as_str(), member))
        });
        match archive {
            Some((path, member)) => match members.iter_mut().find(|(p, _)| *p == path) {
                Some((_, wanted)) => {
                    wanted.insert(member);
                }
                None => members.push((path, FxHashSet::from_iter([member]))),
            },
            None if name.starts_with('<') => {}
            None => {
                if map(name).is_some_and(|data| has(name, &data)) {
                    return true;
                }
            }
        }
    }
    members.into_iter().any(|(path, wanted)| {
        let Some(data) = map(path) else {
            return false;
        };
        let Ok(archive) = bald_coff_archive::Archive::parse(&data) else {
            return false;
        };
        archive
            .members
            .iter()
            .zip(&archive.names)
            .any(|((_, member), name)| match member {
                bald_coff_archive::Member::Coff(body) => {
                    wanted.contains(name.as_ref()) && has(name, body)
                }
                _ => false,
            })
    })
}

fn map(path: &str) -> Option<memmap2::Mmap> {
    let file = std::fs::File::open(path).ok()?;
    // SAFETY: a read-only map of an input the relink cache proved
    // unchanged; the patch only reads it.
    unsafe { memmap2::Mmap::map(&file) }.ok()
}
