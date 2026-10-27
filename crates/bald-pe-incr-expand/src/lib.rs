//! Which recorded objects changed: loose inputs by name, and the members of
//! rebuilt archives that still select what they did.
use bald_pe_incr_archive::Selection;
use bald_pe_incr_state::state::State;
use std::collections::BTreeMap;

/// Why the changed objects cannot be found, and changed archive members
/// the next full link should record in detail.
pub struct Refusal {
    pub reason: String,
    pub cold: Vec<String>,
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Refusal {
            reason,
            cold: Vec::new(),
        }
    }
}

/// A rebuilt archive's new records: its index in `state.archives`, digest,
/// and (rest digest, symbol index) when its index changed.
pub type ArchiveUpdate = (usize, [u8; 16], Option<Selection>);

/// Changed objects by index in `state.objects`, with their new bytes.
pub type Found<'d> = Vec<(usize, &'d [u8])>;
pub type Expanded<'d> = (Found<'d>, Vec<ArchiveUpdate>, Vec<usize>, bool);

/// The changed objects, by index in `state.objects`, with their new bytes,
/// and the records of rebuilt archives whose index changed.
pub fn changed_objects<'d, D: AsRef<[u8]>>(
    state: &State,
    changed: &'d BTreeMap<String, D>,
    selected: Option<&bald_pe_incr_selection::Selected>,
) -> Result<Expanded<'d>, Refusal> {
    let selected = selected.filter(|proof| proof.matches(state, changed));
    let mut bytes: BTreeMap<String, &'d [u8]> = BTreeMap::new();
    let mut rebuilt = Vec::new();
    let mut present = rustc_hash::FxHashSet::default();
    // Rebuilt archives whose index changed: the members the changes name.
    let mut reindexed: Vec<(&str, rustc_hash::FxHashSet<u64>)> = Vec::new();
    let mut updates = Vec::new();
    let mut unindexed = Vec::new();
    for (at, (path, digest)) in state.archives.iter().enumerate() {
        let Some(data) = changed.get(path).map(AsRef::as_ref) else {
            continue;
        };
        // A DLL linked directly stands for the import library made of it.
        if data.starts_with(b"MZ") {
            return Err(format!("{path}, a DLL linked directly, changed").into());
        }
        let archive = bald_coff_archive::Archive::parse(data)
            .map_err(|_| format!("{path} is no longer a readable archive"))?;
        if let Some((_, _, index)) = state.indexes.iter().find(|(recorded, ..)| recorded == path) {
            let thin = archive
                .members
                .iter()
                .any(|(_, member)| matches!(member, bald_coff_archive::Member::Thin(_)));
            if bald_pe_incr_archive::selection::is_thin(index) != Some(thin) {
                return Err(format!("{path} changed its archive storage kind").into());
            }
        }
        // Ordinary body edits preserve the complete index digest. Only an
        // index edit needs the more detailed member/order proof.
        let new_digest = bald_pe_incr_archive::digest(&archive);
        if new_digest != Some(*digest) {
            let (_, new_selection) = bald_pe_incr_archive::digest_and_selection(&archive);
            match state.indexes.iter().find(|(recorded, ..)| recorded == path) {
                Some((_, rest, index)) => {
                    let (members, selection) = new_selection
                        .and_then(|new| index_changes(new, rest, index, selected.is_some()))
                        .ok_or_else(|| format!("{path} may now select different members"))?;
                    if !preserves_imports(state, at, &archive, &members) {
                        return Err(format!("{path} changes a retained import provider").into());
                    }
                    reindexed.push((path.as_str(), members));
                    updates.push((at, new_digest.unwrap_or([0; 16]), Some(selection)));
                }
                // No member was hot: name the changed ones so the full link
                // records them, and the index with them.
                None => unindexed.push(path.as_str()),
            }
        }
        for ((_, member), name) in archive.members.iter().zip(&archive.names) {
            match member {
                bald_coff_archive::Member::Coff(body) if !name.is_empty() => {
                    let name = format!("{path}({name})");
                    present.insert(name.clone());
                    bytes.insert(name, *body);
                }
                bald_coff_archive::Member::Thin(member) => {
                    let source = std::path::Path::new(path)
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .join(member);
                    present.insert(format!(
                        "{path}({})",
                        bald_coff_archive::path_identity(&source)
                    ));
                }
                bald_coff_archive::Member::Coff(_)
                | bald_coff_archive::Member::Import(_)
                | bald_coff_archive::Member::Meta => {}
            }
        }
        rebuilt.push(path.as_str());
    }
    let mut known = rustc_hash::FxHashSet::default();
    let mut candidates = Vec::new();
    let mut gone = Vec::new();
    for (index, object) in state.objects.iter().enumerate() {
        known.insert(object.name.as_str());
        let thin = bald_pe_incr_pull::source::thin_path(state, &object.name);
        if let Some(path) = thin {
            known.insert(path);
        }
        let data = match changed
            .get(&object.name)
            .or_else(|| thin.and_then(|path| changed.get(path)))
        {
            Some(data) => Some(data.as_ref()),
            None => bytes.get(&object.name).copied(),
        };
        let member_of = rebuilt
            .iter()
            .find(|archive| is_member(&object.name, archive));
        // A linked member that left its rebuilt archive (rustc dropping a
        // codegen unit): the patch removes it.
        if let (Some(_), None) = (member_of, data)
            && !present.contains(&object.name)
        {
            gone.push(index);
            continue;
        }
        if let Some(data) = data {
            candidates.push((index, data));
        }
    }
    // A rebuilt Debug library holds hundreds of MiB of members to compare.
    use rayon::prelude::*;
    let found = candidates
        .into_par_iter()
        .filter_map(|(index, data)| {
            let object = &state.objects[index];
            // The same contents are the same object; no need to parse it.
            if bald_pe_write_plan::coff_bytes_digest(data) == Some(object.digest) {
                return None;
            }
            // Compiled IR leaves an empty source view beside <lto:N> owners.
            // Its new native header, if any, cannot update generated users.
            if object.ranges.iter().all(|run| run.2 == 0)
                && object
                    .detail
                    .as_ref()
                    .is_none_or(|detail| detail.sections.iter().all(|section| section.len == 0))
                && state
                    .objects
                    .iter()
                    .any(|owner| owner.name.starts_with("<lto:"))
            {
                return Some(Err(format!("{} requires LTO code generation", object.name)));
            }
            match bald_coff::CoffObject::parse(object.name.clone(), data) {
                Ok(parsed) => (bald_pe_write_plan::coff_content_digest(&parsed) != object.digest)
                    .then_some(Ok((index, data))),
                Err(_) => Some(Err(format!(
                    "{} no longer parses as a COFF object",
                    object.name
                ))),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    if selected.is_some_and(|proof| !proof.objects_match(state, &found)) {
        return Err("frontend selection bytes changed before patch preparation"
            .to_owned()
            .into());
    }
    if let Some(path) = unindexed.first() {
        let cold = found
            .iter()
            .map(|(index, _)| state.objects[*index].name.clone())
            .filter(|name| unindexed.iter().any(|p| is_member(name, p)))
            .collect();
        return Err(Refusal {
            reason: format!("{path} may now select different members"),
            cold,
        });
    }
    // An index change is only the changed members' own symbols coming and
    // going; placement then refuses any that another object defines or
    // still uses.
    for (path, members) in &reindexed {
        let changed_members: rustc_hash::FxHashSet<u64> = found
            .iter()
            .filter_map(|(index, _)| {
                let name = state.objects[*index].name.strip_prefix(path)?;
                let member = name.strip_prefix('(')?.strip_suffix(')')?;
                Some(bald_pe_incr_archive::member_key(member))
            })
            .collect();
        if selected.is_none()
            && !members.is_subset(&changed_members)
            && !unlinked_changes_select_alike(
                state,
                path,
                changed,
                &found,
                members,
                &changed_members,
            )
        {
            // Name the members, as far as the new archive has them.
            let names: Vec<String> = changed
                .get(*path)
                .and_then(|data| bald_coff_archive::Archive::parse(data.as_ref()).ok())
                .map(|archive| {
                    archive
                        .names
                        .iter()
                        .filter(|name| {
                            let key = bald_pe_incr_archive::member_key(name);
                            members.contains(&key) && !changed_members.contains(&key)
                        })
                        .take(3)
                        .map(|name| name.to_string())
                        .collect()
                })
                .unwrap_or_default();
            return Err(format!(
                "{path} may now select different members ({} unpatched, such as {})",
                members.difference(&changed_members).count(),
                if names.is_empty() {
                    "removed ones".into()
                } else {
                    names.join(", ")
                }
            )
            .into());
        }
    }
    let unknown: Vec<_> = changed
        .keys()
        .filter(|path| !known.contains(path.as_str()) && !rebuilt.contains(&path.as_str()))
        .map(String::as_str)
        .collect();
    if !bald_pe_incr_pull::source::external_paths(state, &unknown) {
        return Err(format!(
            "{} is not an object or archive of the last link",
            unknown[0]
        )
        .into());
    }
    Ok((found, updates, gone, selected.is_some()))
}

fn is_member(name: &str, archive: &str) -> bool {
    name.strip_prefix(archive)
        .is_some_and(|member| member.starts_with('('))
}

/// Import offers live in the fixed state, beyond the indexes a patch updates.
/// A new earlier native provider must retire that offer before a future patch
/// can use it. Ordinary body edits never need this index-only proof.
fn preserves_imports(
    state: &State,
    input: usize,
    archive: &bald_coff_archive::Archive<'_>,
    changed: &rustc_hash::FxHashSet<u64>,
) -> bool {
    if state.importable.names.is_empty() {
        return true;
    }
    // Unchanged members already passed the full link's provider proof. Limit
    // name hashing and import-table lookups to the changed native providers.
    let affected: rustc_hash::FxHashSet<u64> = archive
        .members
        .iter()
        .zip(&archive.names)
        .filter(|((_, member), name)| {
            !matches!(member, bald_coff_archive::Member::Import(_))
                && changed.contains(&bald_pe_incr_archive::member_key(name))
        })
        .map(|((offset, _), _)| *offset)
        .collect();
    for &(name, _) in archive
        .index
        .iter()
        .filter(|(_, offset)| affected.contains(offset))
    {
        let key = bald_pe_incr_state::state::name_key(name);
        let Ok(at) = state.importable.names.binary_search_by_key(&key, |e| e.0) else {
            continue;
        };
        let spec = &state.importable.specs[(state.importable.names[at].1 >> 1) as usize];
        if state.archives[..input]
            .iter()
            .any(|(path, _)| *path == spec.library)
        {
            continue;
        }
        return false;
    }
    true
}

/// The members whose index entries differ from the recorded ones, if the
/// archive's import records and bitcode are as recorded.
fn index_changes(
    (new_rest, new_index): Selection,
    rest: &[u8; 16],
    index: &[(u64, u64)],
    selected: bool,
) -> Option<(rustc_hash::FxHashSet<u64>, Selection)> {
    if new_rest != *rest {
        return None;
    }
    if bald_pe_incr_archive::selection::is_thin(index)?
        != bald_pe_incr_archive::selection::is_thin(&new_index)?
    {
        return None;
    }
    let (old_order, index) = bald_pe_incr_archive::selection::split(index)?;
    let (new_order, new_members) = bald_pe_incr_archive::selection::split(&new_index)?;
    if old_order != new_order && !selected {
        return None;
    }
    let old: rustc_hash::FxHashMap<_, _> = index.iter().copied().collect();
    let new: rustc_hash::FxHashMap<_, _> = new_members.iter().copied().collect();
    // Added/removed members do not renumber this proof. Retained members
    // must keep their relative order: it affects selection and ordered data
    // such as initializer lists, even when every member's bytes are equal.
    if !index
        .iter()
        .filter(|(key, _)| new.contains_key(key))
        .map(|m| m.0)
        .eq(new_members
            .iter()
            .filter(|(key, _)| old.contains_key(key))
            .map(|m| m.0))
    {
        return None;
    }
    let mut members = rustc_hash::FxHashSet::default();
    for (&key, &digest) in &old {
        if new.get(&key) != Some(&digest) {
            members.insert(key);
        }
    }
    for &key in new.keys() {
        if !old.contains_key(&key) {
            members.insert(key);
        }
    }
    Some((members, (new_rest, new_index)))
}

/// Whether index changes of members the link left out (new ones included)
/// leave what a full link selects alike: each name such a member defines
/// resolves nowhere yet, was given up by a re-placed member of the same
/// archive (a patch moves it), or is a COMDAT, whose copies are alike.
fn unlinked_changes_select_alike<D: AsRef<[u8]>>(
    state: &State,
    path: &str,
    changed: &BTreeMap<String, D>,
    found: &[(usize, &[u8])],
    members: &rustc_hash::FxHashSet<u64>,
    changed_members: &rustc_hash::FxHashSet<u64>,
) -> bool {
    let Some(archive) = changed
        .get(path)
        .and_then(|data| bald_coff_archive::Archive::parse(data.as_ref()).ok())
    else {
        return false;
    };
    // Where the archive's re-placed members lie: a name resolving there is
    // one they may give up, which a patch moves.
    let mut released: Vec<(u64, u64)> = Vec::new();
    let mut retained_definitions = rustc_hash::FxHashSet::default();
    for (index, data) in found {
        let object = &state.objects[*index];
        if !object
            .name
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('('))
        {
            continue;
        }
        let Ok(updated) = bald_coff::CoffObject::parse(object.name.clone(), data) else {
            return false;
        };
        for symbol in &updated.symbols {
            if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                && symbol.section_number > 0
            {
                retained_definitions.insert(bald_pe_incr_state::state::name_key(
                    updated.symbol_name(symbol),
                ));
            }
        }
        let place = |out: u32, off: u64, len: u64| {
            let rva = state.outputs[(out & !bald_pe_incr_model::FIXED_RUN) as usize].rva + off;
            (rva, rva + len.max(1))
        };
        match &object.detail {
            Some(detail) => released.extend(
                detail
                    .sections
                    .iter()
                    .map(|s| place(s.out, s.off, s.capacity)),
            ),
            None => released.extend(
                object
                    .ranges
                    .iter()
                    .map(|&(out, off, len)| place(out, off, len)),
            ),
        }
    }
    let released = |key: u128| {
        !retained_definitions.contains(&key)
            && match state.resolve_key(key) {
                Some(bald_pe_incr_model::Resolved::Defined { rva, .. }) => released
                    .iter()
                    .any(|&(start, end)| (start..end).contains(&rva)),
                _ => false,
            }
    };
    let linked: rustc_hash::FxHashSet<&str> =
        state.objects.iter().map(|o| o.name.as_str()).collect();
    let mut first_providers = rustc_hash::FxHashMap::default();
    for &(name, offset) in &archive.index {
        first_providers.entry(name).or_insert(offset);
    }
    for ((offset, member), name) in archive.members.iter().zip(&archive.names) {
        let key = bald_pe_incr_archive::member_key(name);
        if !members.contains(&key) || changed_members.contains(&key) {
            continue;
        }
        if linked.contains(format!("{path}({name})").as_str()) {
            return false;
        }
        let bald_coff_archive::Member::Coff(body) = member else {
            return false;
        };
        let Ok(object) = bald_coff::CoffObject::parse(name.to_string(), body) else {
            return false;
        };
        let Ok(roles) = bald_pe_comdat::comdat_info(&object) else {
            return false;
        };
        for symbol in &object.symbols {
            // Absolute and common definitions provide index names too: a
            // full link pulls the member for them as for section ones.
            let defines = symbol.section_number > 0
                || symbol.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                || symbol.common_size().is_some();
            if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL || !defines {
                continue;
            }
            let symbol_name = object.symbol_name(symbol);
            let key = bald_pe_incr_state::state::name_key(symbol_name);
            let comdat = symbol.section_number > 0
                && roles
                    .get(symbol.section_number as usize - 1)
                    .copied()
                    .flatten()
                    .is_some();
            // A single-provider index can transfer a name without exposing
            // any duplicate chain. Its new first provider wins even for
            // COMDATs, and editing the old object does not release a name
            // that the edited object still defines.
            let first = first_providers.get(symbol_name) == Some(offset);
            if state.resolve_key(key).is_some() && !released(key) && (!comdat || first) {
                return false;
            }
        }
    }
    // Members that are gone altogether were not linked: a linked one is
    // named missing earlier.
    true
}

/// A COFF object with nothing in it: what a removed input becomes.
pub fn empty_object(machine: u16) -> Vec<u8> {
    let mut out = machine.to_le_bytes().to_vec();
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&4u32.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::index_changes;
    fn index(order: u128, thin: bool, members: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let mut v = members.to_vec();
        bald_pe_incr_archive::selection::prepend_order(&mut v, order, thin);
        v
    }
    #[test]
    fn only_fresh_selection_can_change_duplicate_order() {
        let old = index(7, false, &[(1, 2), (3, 4)]);
        let new = index(9, false, &[(1, 2), (3, 8)]);
        assert!(index_changes(([5; 16], new.clone()), &[5; 16], &old, false).is_none());
        assert!(index_changes(([5; 16], new), &[5; 16], &old, true).is_some());
    }
    #[test]
    fn selection_does_not_authorize_opaque_or_physical_order_edits() {
        let old = index(7, false, &[(1, 2), (3, 4)]);
        let reordered = index(9, false, &[(3, 4), (1, 2)]);
        assert!(index_changes(([5; 16], reordered), &[5; 16], &old, true).is_none());
        assert!(index_changes(([6; 16], old.clone()), &[5; 16], &old, true).is_none());
        let thin = index(7, true, &[(1, 2), (3, 4)]);
        assert!(index_changes(([5; 16], thin), &[5; 16], &old, true).is_none());
    }
    #[test]
    fn missing_or_truncated_header_is_never_evidence() {
        let old = index(7, false, &[(1, 2)]);
        for new in [Vec::new(), old[..1].to_vec(), vec![(1, 2)]] {
            assert!(index_changes(([5; 16], new), &[5; 16], &old, true).is_none());
        }
    }
}
