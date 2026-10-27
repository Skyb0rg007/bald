//! Which objects changed: the changed inputs the relink proof named,
//! matched to the objects the state recorded, and the objects that were
//! only renamed (whose debug map entries name them).

use bald_fast_relink_plan::ForeignChanges;
use bald_input_load::InputContext;
use bald_macho_incr_state::StateView;
use bald_macho_patch_snapshot::loading::Loading;
use bald_macho_patch_snapshot::providers::Providers;
use bald_macho_patch_snapshot::record::{member_name, selection_symbols};
use bald_macho_patch_snapshot::{MemberKind, Snapshot};

mod reachability;
pub mod selection;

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
    pub loading: Loading,
    pub providers: Providers,
    /// The recorded member it is, if any.
    pub recorded: Option<usize>,
    /// Current selection proof for a member the patch leaves out. This also
    /// replaces a retained member's old proof after accepting new definitions.
    pub unlinked: Option<u64>,
}

/// A member an archive gained. A full link selects it only if it defines
/// a name the link needs, which the patch learns as it places the changed
/// objects.
pub struct Candidate {
    pub object: Changed,
    /// The external names it defines.
    pub defines: Vec<String>,
    /// Its archive recorded no member the link left out, as under
    /// `-all_load`, or it holds Objective-C data, which `-ObjC` loads:
    /// whether an unneeded one is selected is not known.
    pub selection_unknown: bool,
    /// Its archive in [`Changes::archives`] and its place there.
    pub archive: usize,
    pub member: usize,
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
    /// Members the archives gained, linked only once needed.
    pub candidates: Vec<Candidate>,
}

/// A new dylib import must not bypass an archive provider. This runs only
/// when an edit introduces imports, using current bytes even for unchanged
/// archives. Existing imports and ordinary body patches do not scan members.
pub fn check_archive_imports(
    context: &InputContext<'_>,
    snapshot: &Snapshot,
    changes: &ForeignChanges,
    archives: &[(String, Vec<ArchiveMember>)],
    renamed: &[(String, String)],
    imports: &[String],
) -> Result<(), String> {
    let wanted: Vec<u64> = imports
        .iter()
        .map(|name| bald_input_fingerprint::probe_hash(name.as_bytes()))
        .collect();
    for file in snapshot.files.iter().filter(|file| {
        file.archive
            && (file
                .members
                .iter()
                .any(|m| matches!(m.kind, MemberKind::Unlinked { .. }))
                || changes.files.iter().any(|c| {
                    let current = renamed
                        .iter()
                        .find(|(old, _)| *old == file.path)
                        .map_or(file.path.as_str(), |(_, new)| new.as_str());
                    c.path == current
                }))
    }) {
        let may_provide = |providers: &Providers| {
            wanted
                .iter()
                .any(|key| providers.as_slice().binary_search(key).is_ok())
        };
        let possible = match archives.iter().find(|(path, _)| *path == file.path) {
            Some((_, members)) => members.iter().any(|m| may_provide(&m.providers)),
            None => file.members.iter().any(|m| may_provide(&m.providers)),
        };
        if !possible {
            continue;
        }
        let current = renamed
            .iter()
            .find(|(old, _)| *old == file.path)
            .map_or(file.path.as_str(), |(_, new)| new.as_str());
        let data = if let Some(changed) = changes.files.iter().find(|c| c.path == current) {
            changed.data
        } else {
            bald_input_load::mmap_input(context, std::path::Path::new(current))
                .map_err(|_| "an archive's current providers cannot be read")?
        };
        let path = context.storage().retain(file.path.clone());
        let thin = data.starts_with(bald_ar::THIN_MAGIC);
        let members = bald_input_archive::parse_archive_at_path(
            context,
            path,
            std::path::Path::new(current),
            data,
            thin,
        )
        .map_err(|_| "an archive's current providers cannot be parsed")?;
        for member in members {
            let defined = bald_macho_input::archive::scan_archive_symbols(member.name, member.data)
                .map_err(|_| "an archive's current symbols cannot be read")?;
            let defines = |name: &[u8]| imports.iter().any(|i| i.as_bytes() == name);
            let found = match defined {
                Some(symbols) => symbols.defined.into_iter().any(defines),
                None => {
                    let object = bald_macho_input::parse_bytes(member.name.to_owned(), member.data)
                        .map_err(|_| "an archive's current symbols cannot be parsed")?;
                    object.symbols.iter().any(|s| {
                        s.is_ext()
                            && (s.is_defined_sect() || s.is_common() || s.is_absolute())
                            && defines(object.sym_name(s))
                    })
                }
            };
            if found {
                return Err(
                    "a newly needed name has an archive provider; selection must be replanned"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

/// A gained member may supply the `needed` names it defines only if no
/// member the link left out may define one too: a full link selects the
/// first provider, which may be the old member rather than the new one.
pub fn selected_first(
    snapshot: &Snapshot,
    archives: &[(String, Vec<ArchiveMember>)],
    defines: &[String],
    needed: &[String],
) -> Result<(), String> {
    let unlinked = |kind: &MemberKind| matches!(kind, MemberKind::Unlinked { .. });
    for name in defines.iter().filter(|name| needed.contains(name)) {
        let key = bald_input_fingerprint::probe_hash(name.as_bytes());
        let provides = |providers: &Providers| providers.as_slice().contains(&key);
        let shadowed = snapshot
            .files
            .iter()
            .filter(|file| file.archive)
            .any(
                |file| match archives.iter().find(|(path, _)| *path == file.path) {
                    Some((_, members)) => members.iter().any(|member| {
                        member
                            .recorded
                            .is_some_and(|index| unlinked(&file.members[index].kind))
                            && provides(&member.providers)
                    }),
                    None => (file.members.iter())
                        .any(|member| unlinked(&member.kind) && provides(&member.providers)),
                },
            );
        if shadowed {
            return Err(format!(
                "{name} is newly needed, and a member the link left out may define it"
            ));
        }
    }
    Ok(())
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
    let mut candidates = Vec::new();
    let mut archives = Vec::new();
    let mut unlinked_defines = rustc_hash::FxHashSet::default();
    let loaded = context.cache_read().loaded().ok_or("no relink cache")?;
    let incoming = changes
        .cache
        .rename
        .as_ref()
        .map_or(&[][..], |r| r.renamed.as_slice());
    let aliases = snapshot
        .input_renames(loaded.notes, loaded.notes_off, incoming)
        .ok_or("the snapshot input positions do not match the cache")?;
    if aliases.historical {
        let paths: rustc_hash::FxHashSet<_> =
            snapshot.files.iter().map(|f| f.path.as_str()).collect();
        let archives: rustc_hash::FxHashSet<_> = snapshot
            .files
            .iter()
            .filter(|f| f.archive)
            .map(|f| f.path.as_str())
            .collect();
        if (0..state.object_count()).any(|index| {
            let name = state.object_name(index);
            !paths.contains(name)
                && !(name.ends_with(')')
                    && name
                        .rmatch_indices('(')
                        .any(|(at, _)| archives.contains(&name[..at])))
        }) {
            return Err("a renamed object's source position was not recorded".into());
        }
    }
    let mut renamed = aliases.paths;
    let previous: rustc_hash::FxHashMap<_, _> = renamed
        .iter()
        .map(|(old, new)| (new.as_str(), old.as_str()))
        .collect();
    let mut member_renames = Vec::new();
    // An archive can be unchanged while another input is patched. Its linked
    // members must follow a null rename too, both for pulls in this patch and
    // for the state saved for the next one. Per-member renames below override
    // these when a rebuild also changed a member's own name.
    if !renamed.is_empty() {
        let current: rustc_hash::FxHashMap<_, _> = renamed
            .iter()
            .map(|(old, new)| (old.as_str(), new.as_str()))
            .collect();
        for index in 0..state.object_count() {
            let name = state.object_name(index);
            if name.ends_with(')')
                && let Some((at, new)) = name
                    .rmatch_indices('(')
                    .find_map(|(at, _)| Some((at, current.get(&name[..at])?)))
            {
                member_renames.push((name.to_owned(), format!("{new}{}", &name[at..])));
            }
        }
    }
    for changed in &changes.files {
        let data: &'static [u8] = changed.data;
        // rustc deletes the object it writes for each link (symbols.o) as
        // soon as the link returns, before the snapshot is taken: a loose
        // object the state holds is found by its name there.
        let original = previous
            .get(changed.path.as_str())
            .copied()
            .unwrap_or(&changed.path);
        let file = (snapshot.files.iter()).find(|file| file.path == original);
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
            if file.members.len() != 1 || Loading::of(data) != Some(file.members[0].loading) {
                return Err("a changed object's loading dependencies changed".into());
            }
            let index = index_of(&file.path).ok_or("a changed object was not linked")?;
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
        // Members match by codegen unit (`bald_rustc_unit_name`): a rustc
        // rebuild renames only its per-invocation component. Others match
        // by name. One no recorded member matches is new.
        let now_names: Vec<String> = (members.iter())
            .map(|member| member_name(name, member.name))
            .collect();
        let pairs = bald_rustc_unit_name::match_units(
            file.members.iter().map(|member| member.name.as_str()),
            now_names.iter().map(String::as_str),
        );
        // Matching by name permits additions/removals and rustc renames,
        // but cannot prove a new order's lazy or weak-definition winners.
        if !pairs.iter().flatten().is_sorted_by(|a, b| a < b) {
            return Err("a changed archive's retained members were reordered".into());
        }
        let mut matched = vec![false; file.members.len()];
        let hashes: Vec<u64> = {
            use rayon::prelude::*;
            (members.par_iter())
                .map(|member| bald_input_fingerprint::probe_hash(member.data))
                .collect()
        };
        let mut now_members = Vec::with_capacity(members.len());
        for (((member, hash), now), recorded) in
            members.iter().zip(hashes).zip(now_names).zip(pairs)
        {
            // The member's bytes, as a slice of the archive's, which live on.
            let bytes = || -> Result<&'static [u8], String> {
                let start = (member.data.as_ptr() as usize)
                    .checked_sub(data.as_ptr() as usize)
                    .ok_or("an archive member lies outside its archive")?;
                data.get(start..start + member.data.len())
                    .ok_or_else(|| "an archive member lies outside its archive".into())
            };
            let Some(recorded_index) = recorded else {
                let loading = Loading::of(member.data)
                    .ok_or("a new member's loading commands cannot be read")?;
                if loading.autolink {
                    return Err("a new archive member has autolink commands".into());
                }
                // A new member: a candidate the patch links once needed.
                let defines: Vec<String> =
                    bald_macho_input::archive::scan_archive_symbols(member.name, member.data)
                        .ok()
                        .flatten()
                        .ok_or("an archive's new member cannot be read")?
                        .defined
                        .iter()
                        .map(|name| String::from_utf8_lossy(name).into_owned())
                        .collect();
                // Selection may take it over the dylib the image binds to.
                if let Some(name) = defines.iter().find(|name| state.import(name).is_some()) {
                    return Err(format!(
                        "an archive's new member defines {name}, which the image imports"
                    ));
                }
                if let Some(name) = defines.iter().find(|name| state.global(name).is_some()) {
                    return Err(format!(
                        "an archive's new member defines {name}, which the image defines"
                    ));
                }
                let all_linked = !(file.members.iter())
                    .any(|member| matches!(member.kind, MemberKind::Unlinked { .. }));
                candidates.push(Candidate {
                    object: Changed {
                        // Numbered when it is linked.
                        index: usize::MAX,
                        name: member.name.to_owned(),
                        data: bytes()?,
                    },
                    defines,
                    selection_unknown: all_linked || loading.objc,
                    archive: archives.len(),
                    member: now_members.len(),
                });
                let mut providers = Providers::default();
                let symbols = selection_symbols(member.name, member.data, Some(&mut providers));
                now_members.push(ArchiveMember {
                    name: now,
                    content: hash,
                    loading,
                    providers,
                    recorded: None,
                    unlinked: Some(symbols),
                });
                continue;
            };
            matched[recorded_index] = true;
            let recorded = &file.members[recorded_index];
            if hash != recorded.content && Loading::of(member.data) != Some(recorded.loading) {
                return Err("a changed archive member's loading dependencies changed".into());
            }
            now_members.push(ArchiveMember {
                name: now.clone(),
                content: hash,
                loading: recorded.loading,
                providers: recorded.providers.clone(),
                recorded: Some(recorded_index),
                unlinked: None,
            });
            let old = format!("{}({})", file.path, recorded.name);
            if hash == recorded.content {
                if old != member.name {
                    member_renames.push((old, member.name.to_owned()));
                }
                continue;
            }
            match &recorded.kind {
                MemberKind::Unlinked { symbols } => {
                    // Selection reads only external names: the member stays
                    // out while it defines nothing the image still lacks.
                    let mut providers = Providers::default();
                    let now = selection_symbols(member.name, member.data, Some(&mut providers));
                    let current = now_members.last_mut().unwrap();
                    current.providers = providers;
                    current.unlinked = Some(now);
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
                            // Selection may now take it over the member or
                            // archive that defines the name.
                            if state.global(&name).is_some() {
                                return Err(format!(
                                    "an archive member the link left out now defines {name}, which the image defines"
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
            if !matched[index] && recorded.loading.autolink {
                return Err("a removed archive member had autolink commands".into());
            }
            if !matched[index] && matches!(recorded.kind, MemberKind::Linked(_)) {
                let old = format!("{}({})", file.path, recorded.name);
                removed.push(index_of(&old).ok_or("a lost member was not linked")?);
            }
        }
        archives.push((file.path.clone(), now_members));
    }
    drop(previous);
    renamed.extend(member_renames);
    Ok(Changes {
        objects,
        removed,
        archives,
        renamed,
        unlinked_defines,
        candidates,
    })
}

/// Parse changed inputs and apply the same archive visibility as a full link.
pub fn parse(
    changed: &[Changed],
    hidden_archives: &[std::path::PathBuf],
    no_inits: bool,
    platform: u32,
) -> Result<Vec<bald_macho_input::MachoObject<'static>>, String> {
    use rayon::prelude::*;
    let mut objects: Vec<_> = changed
        .par_iter()
        .map(|object| bald_macho_input::parse_bytes(object.name.clone(), object.data))
        .collect::<Result<_, _>>()
        .map_err(|error| error.to_string())?;
    for object in &objects {
        object
            .validate_platform(platform)
            .map_err(|error| error.to_string())?;
    }
    if no_inits
        && let Some(object) = objects
            .iter()
            .find(|object| bald_macho_driver_ld64::has_initializer(object))
    {
        return Err(format!("static initializer found in '{}'", object.name));
    }
    bald_macho_driver_ld64::hide_archives(&mut objects, hidden_archives);
    Ok(objects)
}

#[cfg(test)]
mod tests {
    use super::selected_first;
    use bald_macho_patch_snapshot::loading::Loading;
    use bald_macho_patch_snapshot::providers::Providers;
    use bald_macho_patch_snapshot::{FileRecord, MemberKind, MemberRecord, ObjectRecord, Snapshot};

    fn member(defines: &str, linked: bool) -> MemberRecord {
        let mut providers = Providers::default();
        if !linked {
            providers.push(bald_input_fingerprint::probe_hash(defines.as_bytes()));
        }
        MemberRecord {
            name: format!("{defines}.o"),
            content: 0,
            loading: Loading::UNKNOWN,
            providers,
            kind: if linked {
                MemberKind::Linked(ObjectRecord {
                    structure: 0,
                    sections: Vec::new(),
                })
            } else {
                MemberKind::Unlinked { symbols: 0 }
            },
        }
    }

    /// A full link selects the old member left out for `_foo`, not a member
    /// the archive gained that also defines it.
    #[test]
    fn a_gained_member_does_not_displace_an_unlinked_provider() {
        let snapshot = Snapshot {
            uuid: [0; 16],
            generation: [0; 16],
            direct_files: Vec::new(),
            files: vec![FileRecord {
                path: "libx.a".into(),
                archive: true,
                members: vec![member("_used", true), member("_foo", false)],
            }],
        };
        let needed = ["_foo".to_owned()];
        let defines = ["_foo".to_owned(), "_bar".to_owned()];
        assert!(selected_first(&snapshot, &[], &defines, &needed).is_err());
        assert!(selected_first(&snapshot, &[], &defines[1..], &needed).is_ok());
        assert!(selected_first(&snapshot, &[], &defines, &["_bar".to_owned()]).is_ok());
    }
}
