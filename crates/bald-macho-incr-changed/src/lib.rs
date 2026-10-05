//! Which objects changed: the changed inputs the relink proof named,
//! matched to the objects the state recorded, and the objects that were
//! only renamed (whose debug map entries name them).

use bald_fast_relink_plan::ForeignChanges;
use bald_input_load::InputContext;
use bald_macho_incr_state::StateView;
use bald_macho_patch_snapshot::record::{member_name, selection_symbols};
use bald_macho_patch_snapshot::{MemberKind, Snapshot};
use rustc_hash::FxHashMap;

/// A changed object: which recorded object it replaces, and its new name
/// and bytes, which live for the rest of the process.
pub struct Changed {
    pub index: usize,
    pub name: String,
    pub data: &'static [u8],
}

/// A changed archive's member now.
pub struct ArchiveMember {
    pub name: String,
    /// A hash of its bytes.
    pub content: u64,
    /// The recorded member it is, if any.
    pub recorded: Option<usize>,
}

pub struct Changes {
    /// The changed objects; one a patch adds has an index past the state's
    /// objects.
    pub objects: Vec<Changed>,
    /// Recorded objects that are gone: members an archive lost.
    pub removed: Vec<usize>,
    /// Each changed archive's members now, by (cached path, member names,
    /// content hashes and the recorded member each was, if any), for the
    /// snapshot the next patch reads.
    pub archives: Vec<(String, Vec<ArchiveMember>)>,
    /// Objects renamed without changing, as (old name, new name), loose
    /// objects by path and archive members as `archive(member)`.
    pub renamed: Vec<(String, String)>,
    /// Names that archive members the link left out now define: one of
    /// them newly needed would select its member, so it is no import.
    pub unlinked_defines: rustc_hash::FxHashSet<String>,
}

/// What matches a member across builds: its codegen unit, for a rustc
/// object, else its name.
fn member_key(name: &str) -> &str {
    let parts: Vec<&str> = name.split('.').collect();
    if name.ends_with(".rcgu.o") && parts.len() >= 5 {
        parts[1]
    } else {
        name
    }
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
    let mut removed = Vec::new();
    let mut added = 0;
    let mut archives = Vec::new();
    let mut unlinked_defines = rustc_hash::FxHashSet::default();
    let mut renamed: Vec<(String, String)> = (changes.cache.rename.iter())
        .flat_map(|rename| rename.renamed.iter().cloned())
        .collect();
    for changed in &changes.files {
        let data: &'static [u8] = changed.data;
        // rustc deletes the object it writes for each link (symbols.o) as
        // soon as the link returns, before the snapshot is taken: a loose
        // object the state holds is found by its name there.
        let file = (snapshot.files.iter()).find(|file| file.path == changed.cache_path);
        let Some(file) = file else {
            let index = (!data.starts_with(bald_ar::ARCHIVE_MAGIC))
                .then(|| index_of(&changed.cache_path))
                .flatten()
                .ok_or_else(|| {
                    format!(
                        "{}, a changed input, is not an object or archive the link recorded",
                        changed.cache_path
                    )
                })?;
            objects.push(Changed {
                index,
                name: changed.path.clone(),
                data,
            });
            continue;
        };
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
        // Members match by codegen unit: rustc names each
        // `crate-hash.unit.tag.rcgu.o`, and a build renames only the tag.
        // Others match by name. One no recorded member matches is new.
        let recorded_by_key: FxHashMap<&str, usize> = (file.members.iter().enumerate())
            .map(|(index, member)| (member_key(&member.name), index))
            .collect();
        let mut matched = vec![false; file.members.len()];
        let hashes: Vec<u64> = {
            use rayon::prelude::*;
            (members.par_iter())
                .map(|member| bald_input_fingerprint::probe_hash(member.data))
                .collect()
        };
        let mut now_members = Vec::with_capacity(members.len());
        for (member, hash) in members.iter().zip(hashes) {
            let now = member_name(name, member.name);
            // The member's bytes, as a slice of the archive's, which live on.
            let bytes = || -> Result<&'static [u8], String> {
                let start = (member.data.as_ptr() as usize)
                    .checked_sub(data.as_ptr() as usize)
                    .ok_or("an archive member lies outside its archive")?;
                data.get(start..start + member.data.len())
                    .ok_or_else(|| "an archive member lies outside its archive".into())
            };
            let Some(&recorded_index) = recorded_by_key
                .get(member_key(&now))
                .filter(|&&index| !matched[index])
            else {
                // A new member, placed as a new object: a patch adds it.
                now_members.push(ArchiveMember {
                    name: now,
                    content: hash,
                    recorded: None,
                });
                objects.push(Changed {
                    index: state.object_count() + added,
                    name: member.name.to_owned(),
                    data: bytes()?,
                });
                added += 1;
                continue;
            };
            matched[recorded_index] = true;
            let recorded = &file.members[recorded_index];
            now_members.push(ArchiveMember {
                name: now.clone(),
                content: hash,
                recorded: Some(recorded_index),
            });
            let old = format!("{}({})", changed.cache_path, recorded.name);
            if hash == recorded.content {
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
                    objects.push(Changed {
                        index: index_of(&old).ok_or("a changed member was not linked")?,
                        name: member.name.to_owned(),
                        data: bytes()?,
                    });
                }
            }
        }
        // Linked members no member matches are gone.
        for (index, recorded) in file.members.iter().enumerate() {
            if !matched[index] && matches!(recorded.kind, MemberKind::Linked(_)) {
                let old = format!("{}({})", changed.cache_path, recorded.name);
                removed.push(index_of(&old).ok_or("a lost member was not linked")?);
            }
        }
        archives.push((changed.cache_path.clone(), now_members));
    }
    Ok(Changes {
        objects,
        removed,
        archives,
        renamed,
        unlinked_defines,
    })
}
