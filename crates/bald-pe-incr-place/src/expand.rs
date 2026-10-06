//! Which recorded objects changed: loose inputs by name, and the members of
//! rebuilt archives that still select what they did.
use bald_pe_incr_state::state::State;
use std::collections::BTreeMap;

/// The changed objects, by index in `state.objects`, with their new bytes.
pub fn changed_objects<'d, D: AsRef<[u8]>>(
    state: &State,
    changed: &'d BTreeMap<String, D>,
) -> Result<Vec<(usize, &'d [u8])>, String> {
    let mut bytes: BTreeMap<String, &'d [u8]> = BTreeMap::new();
    let mut rebuilt = Vec::new();
    for (path, digest) in &state.archives {
        let Some(data) = changed.get(path).map(AsRef::as_ref) else {
            continue;
        };
        if bald_pe_incremental::incremental::archive_digest(data) != Some(*digest) {
            return Err(format!("{path} may now select different members"));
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
        let member_of = rebuilt.iter().find(|archive| {
            object
                .name
                .strip_prefix(**archive)
                .is_some_and(|member| member.starts_with('('))
        });
        if let (Some(archive), None) = (member_of, data) {
            return Err(format!(
                "{} is no longer a uniquely named member of {archive}",
                object.name
            ));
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
    if let Some(path) = changed
        .keys()
        .find(|path| !known.contains(path.as_str()) && !rebuilt.contains(&path.as_str()))
    {
        return Err(format!(
            "{path} is not an object or archive of the last link"
        ));
    }
    Ok(found)
}
