//! Which objects changed: the changed inputs the relink proof named,
//! matched to the objects the state recorded, and the objects that were
//! only renamed (whose debug map entries name them).

use bald_fast_relink_plan::ForeignChanges;
use bald_input_load::InputContext;
use bald_macho_incr_state::StateView;
use bald_macho_patch_snapshot::record::{member_name, selection_symbols};
use bald_macho_patch_snapshot::{MemberKind, Snapshot};

/// A changed object: which recorded object it replaces, and its new name
/// and bytes, which live for the rest of the process.
pub struct Changed {
    pub index: usize,
    pub name: String,
    pub data: &'static [u8],
}

pub struct Changes {
    pub objects: Vec<Changed>,
    /// Each changed archive's members now, by (cached path, member names
    /// and content hashes), for the snapshot the next patch reads.
    pub archives: Vec<(String, Vec<(String, u64)>)>,
    /// Objects renamed without changing, as (old name, new name), loose
    /// objects by path and archive members as `archive(member)`.
    pub renamed: Vec<(String, String)>,
}

/// The objects `changes` changed. Every recorded object is found by name
/// in `state`, and every archive member's change is proven with the
/// same-size snapshot's per-member hashes.
pub fn changed_objects(
    context: &InputContext<'_>,
    state: &StateView<'_>,
    snapshot: &Snapshot,
    changes: &ForeignChanges,
) -> Result<Changes, String> {
    let index_of = |name: &str| -> Option<usize> {
        (0..state.object_count()).find(|&index| state.object_name(index) == name)
    };
    let mut objects = Vec::new();
    let mut archives = Vec::new();
    let mut renamed: Vec<(String, String)> = (changes.cache.rename.iter())
        .flat_map(|rename| rename.renamed.iter().cloned())
        .collect();
    for changed in &changes.files {
        let file = (snapshot.files.iter())
            .find(|file| file.path == changed.cache_path)
            .ok_or("a changed input is not an object or archive the link recorded")?;
        let data: &'static [u8] = changed.data;
        if !file.archive {
            let index = index_of(&changed.cache_path).ok_or("a changed object was not linked")?;
            objects.push(Changed {
                index,
                name: changed.path.clone(),
                data,
            });
            continue;
        }
        if !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
            return Err("a changed archive is no longer an archive".into());
        }
        let name: &'static str = Box::leak(changed.path.clone().into_boxed_str());
        let members = bald_input_archive::parse_archive(context, name, data, false)
            .map_err(|_| "a changed archive does not parse")?;
        if members.len() != file.members.len() {
            return Err("a changed archive gained or lost members".into());
        }
        // Members match by position: rustc renames every codegen unit's
        // object on every build, keeping its length.
        let hashes: Vec<u64> = {
            use rayon::prelude::*;
            (members.par_iter())
                .map(|member| bald_input_fingerprint::probe_hash(member.data))
                .collect()
        };
        let mut now_members = Vec::with_capacity(members.len());
        for ((member, recorded), hash) in members.iter().zip(&file.members).zip(hashes) {
            let now = member_name(name, member.name);
            now_members.push((now.clone(), hash));
            if now.len() != recorded.name.len() {
                return Err("a changed archive's members were renamed or reordered".into());
            }
            let old = format!("{}({})", changed.cache_path, recorded.name);
            if now_members
                .last()
                .is_some_and(|&(_, hash)| hash == recorded.content)
            {
                if old != member.name {
                    renamed.push((old, member.name.to_owned()));
                }
                continue;
            }
            match &recorded.kind {
                MemberKind::Unlinked { symbols } => {
                    // Selection reads only external names: the member stays out.
                    let now = selection_symbols(member.name, member.data);
                    if now == u64::MAX || now != *symbols {
                        return Err("an archive member the link left out now defines or needs other symbols".into());
                    }
                }
                MemberKind::Linked(_) => {
                    // The member's bytes, as a slice of the archive's, which live on.
                    let start = (member.data.as_ptr() as usize)
                        .checked_sub(data.as_ptr() as usize)
                        .ok_or("an archive member lies outside its archive")?;
                    objects.push(Changed {
                        index: index_of(&old).ok_or("a changed member was not linked")?,
                        name: member.name.to_owned(),
                        data: data
                            .get(start..start + member.data.len())
                            .ok_or("an archive member lies outside its archive")?,
                    });
                }
            }
        }
        archives.push((changed.cache_path.clone(), now_members));
    }
    Ok(Changes {
        objects,
        archives,
        renamed,
    })
}

/// Recorded objects `indices`, as this link reads them: objects that did
/// not change but that the changed ones now need more of, such as
/// definitions dead stripping left out before. Each archive is mapped and
/// parsed once.
pub fn load_objects(
    context: &InputContext<'_>,
    state: &StateView<'_>,
    indices: &[usize],
    renamed: &[(String, String)],
) -> Result<Vec<Changed>, String> {
    let map = |path: &str| -> Result<&'static [u8], String> {
        let file = std::fs::File::open(path).map_err(|_| format!("{path} cannot be read"))?;
        // SAFETY: a read-only view of an input, as every link takes.
        let map =
            unsafe { memmap2::Mmap::map(&file) }.map_err(|_| format!("{path} cannot be read"))?;
        Ok(&Box::leak(Box::new(map))[..])
    };
    let mut archives: rustc_hash::FxHashMap<String, rustc_hash::FxHashMap<String, &'static [u8]>> =
        rustc_hash::FxHashMap::default();
    let mut loaded = Vec::with_capacity(indices.len());
    for &index in indices {
        let recorded = state.object_name(index);
        let name = (renamed.iter())
            .find(|(old, _)| old == recorded)
            .map_or(recorded, |(_, new)| new.as_str())
            .to_owned();
        let member = name.strip_suffix(')').and_then(|rest| rest.split_once('('));
        let Some((archive, _)) = member else {
            loaded.push(Changed {
                index,
                data: map(&name)?,
                name,
            });
            continue;
        };
        if !archives.contains_key(archive) {
            let data = map(archive)?;
            let path: &'static str = Box::leak(archive.to_owned().into_boxed_str());
            let members = bald_input_archive::parse_archive(context, path, data, false)
                .map_err(|_| format!("{archive} does not parse"))?;
            // Each member's bytes, as a slice of the mapping, which lives on.
            let by_name = (members.iter())
                .filter_map(|member| {
                    let start =
                        (member.data.as_ptr() as usize).checked_sub(data.as_ptr() as usize)?;
                    Some((
                        member.name.to_owned(),
                        data.get(start..start + member.data.len())?,
                    ))
                })
                .collect();
            archives.insert(archive.to_owned(), by_name);
        }
        let data = *archives[archive]
            .get(&name)
            .ok_or_else(|| format!("{name} is no longer in its archive"))?;
        loaded.push(Changed { index, name, data });
    }
    Ok(loaded)
}

/// The recorded objects that define, in a part dead stripping dropped, a
/// name `changed` refers to; and those such objects refer to in turn. A
/// patch places them too, and knowing them up front spares placing the
/// changed objects twice to find them.
pub fn dropped_definers(
    changed: &[Changed],
    parsed: &[bald_macho_input::MachoObject<'static>],
    state: &StateView<'_>,
) -> Vec<usize> {
    use rayon::prelude::*;
    let mut present: rustc_hash::FxHashSet<usize> =
        changed.iter().map(|object| object.index).collect();
    let found: Vec<usize> = (parsed.par_iter())
        .flat_map_iter(|parsed| {
            let mut definers = Vec::new();
            {
                for symbol in &parsed.symbols {
                    if symbol.is_stab() || !symbol.is_ext() || symbol.is_defined_sect() {
                        continue;
                    }
                    if let Some(global) = state
                        .global_index_bytes(parsed.sym_name(symbol))
                        .map(|index| state.global_at(index))
                        && global.addr == 0
                        && global.definer != u32::MAX
                    {
                        definers.push(global.definer as usize);
                    }
                }
            }
            definers
        })
        .collect();
    let mut queue: Vec<usize> = found
        .into_iter()
        .filter(|&index| present.insert(index))
        .collect();
    let mut pulled = Vec::new();
    while let Some(index) = queue.pop() {
        pulled.push(index);
        for global in state.refs(index) {
            let global = state.global_at(global);
            let definer = global.definer as usize;
            if global.addr == 0 && global.definer != u32::MAX && present.insert(definer) {
                queue.push(definer);
            }
        }
    }
    pulled.sort_unstable();
    pulled
}
