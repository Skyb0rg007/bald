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

/// The changed objects, by index in `state.objects`, with their new bytes,
/// and the records of rebuilt archives whose index changed.
pub fn changed_objects<'d, D: AsRef<[u8]>>(
    state: &State,
    changed: &'d BTreeMap<String, D>,
) -> Result<(Found<'d>, Vec<ArchiveUpdate>), Refusal> {
    let mut bytes: BTreeMap<String, &'d [u8]> = BTreeMap::new();
    let mut rebuilt = Vec::new();
    // Rebuilt archives whose index changed: the members the changes name.
    let mut reindexed: Vec<(&str, rustc_hash::FxHashSet<u64>)> = Vec::new();
    let mut updates = Vec::new();
    let mut unindexed = Vec::new();
    for (at, (path, digest)) in state.archives.iter().enumerate() {
        let Some(data) = changed.get(path).map(AsRef::as_ref) else {
            continue;
        };
        let new_digest = bald_pe_incremental::incremental::archive_digest(data);
        if new_digest != Some(*digest) {
            match state.indexes.iter().find(|(recorded, ..)| recorded == path) {
                Some((_, rest, index)) => {
                    let (members, selection) = index_changes(data, rest, index)
                        .ok_or_else(|| format!("{path} may now select different members"))?;
                    reindexed.push((path.as_str(), members));
                    updates.push((at, new_digest.unwrap_or([0; 16]), Some(selection)));
                }
                // No member was hot: name the changed ones so the full link
                // records them, and the index with them.
                None => unindexed.push(path.as_str()),
            }
        }
        let archive = bald_coff_archive::Archive::parse(data)
            .map_err(|_| format!("{path} is no longer a readable archive"))?;
        for ((_, member), name) in archive.members.iter().zip(&archive.names) {
            if let bald_coff_archive::Member::Coff(body) = member
                && !name.is_empty()
            {
                bytes.insert(format!("{path}({name})"), body);
            }
        }
        rebuilt.push(path.as_str());
    }
    let mut known = rustc_hash::FxHashSet::default();
    let mut candidates = Vec::new();
    for (index, object) in state.objects.iter().enumerate() {
        known.insert(object.name.as_str());
        let data = match changed.get(&object.name) {
            Some(data) => Some(data.as_ref()),
            None => bytes.get(&object.name).copied(),
        };
        let member_of = rebuilt
            .iter()
            .find(|archive| is_member(&object.name, archive));
        if let (Some(archive), None) = (member_of, data) {
            return Err(format!(
                "{} is no longer a uniquely named member of {archive}",
                object.name
            )
            .into());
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
            // The same bytes are the same object.
            if bald_pe_incr_state::state::raw_hash(data) == object.raw {
                return None;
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
        if !members.is_subset(&changed_members) {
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
                if names.is_empty() { "removed ones".into() } else { names.join(", ") }
            )
            .into());
        }
    }
    if let Some(path) = changed
        .keys()
        .find(|path| !known.contains(path.as_str()) && !rebuilt.contains(&path.as_str()))
    {
        return Err(format!("{path} is not an object or archive of the last link").into());
    }
    Ok((found, updates))
}

fn is_member(name: &str, archive: &str) -> bool {
    name.strip_prefix(archive)
        .is_some_and(|member| member.starts_with('('))
}

/// The members whose index entries differ from the recorded ones, if the
/// archive's import records and bitcode are as recorded.
fn index_changes(
    data: &[u8],
    rest: &[u8; 16],
    index: &[(u64, u64)],
) -> Option<(rustc_hash::FxHashSet<u64>, Selection)> {
    let (new_rest, new_index) = bald_pe_incr_archive::selection(data)?;
    if new_rest != *rest {
        return None;
    }
    let (mut old, mut new) = (index.iter().peekable(), new_index.iter().peekable());
    let mut members = rustc_hash::FxHashSet::default();
    loop {
        match (old.peek(), new.peek()) {
            (None, None) => break,
            (Some(a), Some(b)) if a == b => {
                old.next();
                new.next();
            }
            (Some(a), Some(b)) if a.0 == b.0 => {
                members.insert(a.0);
                old.next();
                new.next();
            }
            (Some(a), Some(b)) if a.0 < b.0 => {
                members.insert(a.0);
                old.next();
            }
            (Some(a), None) => {
                members.insert(a.0);
                old.next();
            }
            (_, Some(b)) => {
                members.insert(b.0);
                new.next();
            }
        }
    }
    Some((members, (new_rest, new_index)))
}
