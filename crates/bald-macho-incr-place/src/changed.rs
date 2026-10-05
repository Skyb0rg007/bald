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
    /// Names that archive members the link left out now define: one of
    /// them newly needed would select its member, so it is no import.
    pub unlinked_defines: rustc_hash::FxHashSet<String>,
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
    let mut unlinked_defines = rustc_hash::FxHashSet::default();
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
                    // Selection reads only external names: the member stays
                    // out while it defines nothing the image still lacks.
                    let now = selection_symbols(member.name, member.data);
                    if now != *symbols {
                        let defined = bald_macho_input::archive::scan_archive_symbols(
                            member.name,
                            member.data,
                        )
                        .ok()
                        .flatten()
                        .ok_or("an archive member the link left out cannot be read")?
                        .defined;
                        for name in defined {
                            let name = String::from_utf8_lossy(name);
                            if state.import(&name).is_some() {
                                return Err(format!(
                                    "an archive member the link left out now defines {name}, which the image imports"
                                ));
                            }
                            unlinked_defines.insert(name.into_owned());
                        }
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
        unlinked_defines,
    })
}
