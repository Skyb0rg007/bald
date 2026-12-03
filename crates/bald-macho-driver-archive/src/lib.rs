pub mod lto;
use anyhow::Result;
use bald_input_archive as archive;
use bald_input_load::InputContext;
use bald_input_storage::par_collect_ok;
use bald_macho_input as macho_input;
use bald_macho_load_types::{ArchiveMember, ArchiveName, LoadedInput};
use bald_macho_names::diagnostic_symbol;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

pub mod order;
pub mod ordered;
mod selection;
pub mod visibility;

pub fn extract_archive_members<'link>(
    objects: &mut Vec<macho_input::MachoObject<'link>>,
    members: Vec<ArchiveMember<'link>>,
    why_load: bool,
    demangle: bool,
    link_roots: &[&[u8]],
) -> Result<Vec<ArchiveMember<'link>>> {
    extract_archive_members_cached(
        bald_input_cache_state::CacheRecorder::disabled().read(),
        objects,
        members,
        why_load,
        demangle,
        link_roots,
        (None, None),
    )
}

/// Whether a member may not be loaded for a name: a dylib before its
/// archive on the command line exports it.
pub type Shadowed<'a> = dyn Fn(usize, &[u8]) -> bool + Sync + 'a;

/// The shadow check, and the work it needs first. That work runs beside
/// the start of extraction, which does not consult the check until every
/// member's definitions are numbered.
pub struct Shadow<'a> {
    pub prepare: &'a (dyn Fn() -> Result<()> + Sync + 'a),
    pub shadowed: &'a Shadowed<'a>,
}
type ArchiveOrder = FxHashMap<usize, (usize, usize)>;

pub fn extract_archive_members_cached<'link>(
    cache: bald_input_cache_state::CacheRead<'_>,
    objects: &mut Vec<macho_input::MachoObject<'link>>,
    members: Vec<ArchiveMember<'link>>,
    why_load: bool,
    demangle: bool,
    link_roots: &[&[u8]],
    (shadow, order): (Option<Shadow<'_>>, Option<&ArchiveOrder>),
) -> Result<Vec<ArchiveMember<'link>>> {
    if members.is_empty() {
        return Ok(members);
    }
    let eager = objects.len();
    let read_order = order.map(|order| {
        let mut nodes: Vec<_> = objects
            .iter()
            .map(|object| object.data)
            .chain(members.iter().map(|member| match member {
                ArchiveMember::Parsed(object) => object.data,
                ArchiveMember::Lazy { data, .. } => *data,
            }))
            .enumerate()
            .map(|(index, data)| (order.get(&(data.as_ptr() as usize)).copied().unwrap_or((usize::MAX, index)), index))
            .collect();
        nodes.sort_unstable();
        nodes.into_iter().map(|(_, index)| index).collect::<Vec<_>>()
    });
    let load_order = {
        // Every name below is a view into an input mapping retained for the
        // link, so selection allocates no owned byte vector per name.
        let objects_view: &[macho_input::MachoObject<'link>] = objects;
        let number = || {
            let member_symbols: Vec<bald_archive_providers::Symbols<ArchiveName<'_>>> =
                members.par_iter().map(ArchiveMember::symbols).collect();
            // Only a name some member defines can select one, so only those get
            // dense IDs, in first-definition order; a common symbol counts, as it
            // satisfies a reference just as a section definition does. Each ID's
            // definer is the first member defining it.
            let definitions = member_symbols.iter().map(|symbols| symbols.defined.len()).sum();
            let mut ids: FxHashMap<ArchiveName<'_>, usize> =
                FxHashMap::with_capacity_and_hasher(definitions, Default::default());
            let mut names = Vec::with_capacity(definitions);
            let mut definers = Vec::with_capacity(definitions);
            let member_defined: Vec<Vec<usize>> = (member_symbols.iter().enumerate())
                .map(|(member, symbols)| {
                    (symbols.defined.iter())
                        .map(|&name| {
                            *ids.entry(name).or_insert_with(|| {
                                names.push(name);
                                definers.push(member);
                                names.len() - 1
                            })
                        })
                        .collect()
                })
                .collect();
            // Every other reference is looked up in parallel. A name with no ID
            // could never select a member, and dropping it from the queue keeps
            // the relative order of the rest, so the selection is unchanged.
            let id_of = |name: &ArchiveName<'_>| ids.get(name).copied();
            let dispatcher = id_of(&ArchiveName::new(b"_objc_msgSend"));
            // Only archives offering the dispatcher need this synthetic-demand
            // policy. Explicit selector definitions retain ordinary resolution.
            let local_selectors: FxHashMap<ArchiveName<'_>, ()> = if dispatcher.is_some() {
                objects_view
                    .iter()
                    .flat_map(|object| {
                        object.symbols.iter().filter_map(|symbol| {
                            let name = object.sym_name(symbol);
                            (symbol.is_ext() && symbol.is_defined_sect() && name.starts_with(b"_objc_msgSend$"))
                                .then(|| (ArchiveName::new(name), ()))
                        })
                    })
                    .collect()
            } else {
                FxHashMap::default()
            };
            let demand_id = |name: &ArchiveName<'_>| {
                id_of(name).or_else(|| {
                    dispatcher
                        .filter(|_| name.bytes.starts_with(b"_objc_msgSend$") && !local_selectors.contains_key(name))
                })
            };
            let member_ids: Vec<Option<bald_archive_providers::Symbols<usize>>> = member_symbols
                .par_iter()
                .zip(member_defined)
                .map(|(symbols, defined)| {
                    Some(bald_archive_providers::Symbols {
                        defined,
                        undefined: symbols.undefined.iter().filter_map(demand_id).collect(),
                    })
                })
                .collect();
            let object_ids: Vec<(Vec<usize>, Vec<usize>)> = objects_view
                .par_iter()
                .map(|object| {
                    let symbols = bald_macho_load_types::macho_archive_symbols(object);
                    (
                        symbols.defined.iter().filter_map(id_of).collect(),
                        symbols.undefined.iter().filter_map(demand_id).collect(),
                    )
                })
                .collect();
            let mut roots: Vec<usize> =
                (link_roots.iter()).filter_map(|&root| demand_id(&ArchiveName::new(root))).collect();
            if read_order.is_none() {
                roots.extend(object_ids.iter().flat_map(|(_, undefined)| undefined.iter().copied()));
            }
            (names, definers, member_ids, object_ids, roots)
        };
        let ((names, mut definers, mut member_ids, object_ids, roots), prepared) =
            rayon::join(number, || shadow.as_ref().map_or(Ok(()), |shadow| (shadow.prepare)()));
        prepared?;
        // A name whose first definer comes after a dylib exporting it is
        // the dylib's: no member is loaded for it.
        if let Some(Shadow { shadowed, .. }) = shadow {
            definers.par_iter_mut().zip(&names).for_each(|(definer, name)| {
                if shadowed(*definer, name.bytes) {
                    *definer = usize::MAX;
                }
            });
        }
        // The key covers the whole closure input, so it is built only for a
        // session that can retain the result, and hashes its integers
        // directly rather than formatting them as JSON.
        let session = bald_relink_reuse::Session::open_derived(cache, bald_relink_reuse::ReuseStore::MachoArchives)
            .map(|session| {
                let mut key = bald_relink_reuse::Key::default();
                key.bytes(b"macho-archive-closure");
                key.bytes(&serde_json::to_vec(&read_order).unwrap());
                key.bytes_chunked(&names, |name| name.bytes);
                key.hashed(&definers);
                key.hashed(&object_ids);
                key.hashed(&roots);
                for summary in member_ids.iter().flatten() {
                    key.hashed(&summary.defined);
                    key.hashed(&summary.undefined);
                }
                (session, key.finish())
            });
        type Retained = (Vec<usize>, Vec<(usize, usize)>);
        let retained = session.as_ref().and_then(|&(ref session, key)| {
            let bytes = session.probe_plan(bald_relink_reuse::PlanPhase::ArchiveClosure, key)?;
            let (pulled, causes): Retained = serde_json::from_slice(&bytes).ok()?;
            let offset = if read_order.is_some() { eager } else { 0 };
            if pulled.iter().any(|&id| id >= members.len() + offset)
                || causes.len() != pulled.iter().filter(|&&id| id >= offset).count()
                || causes.iter().any(|&(member, reason)| !pulled.contains(&(member + offset)) || reason >= names.len())
            {
                return None;
            }
            session.accept_plan(bald_relink_reuse::PlanPhase::ArchiveClosure, key, bytes);
            Some((pulled, causes))
        });
        let (pulled, causes) = if let Some(retained) = retained {
            retained
        } else {
            let mut causes = Vec::new();
            let pulled = if let Some(order) = &read_order {
                ordered::extract(
                    ordered::Inputs {
                        objects: &object_ids,
                        members: &member_ids,
                        order,
                        definers: &definers,
                        forced: &[],
                    },
                    &roots,
                    |member, id| causes.push((member, id)),
                )?
            } else {
                selection::extract(
                    names.len(),
                    object_ids.iter().flat_map(|(defined, _)| defined.iter().copied()),
                    roots,
                    &definers,
                    |member, id| {
                        causes.push((member, id));
                        member_ids[member]
                            .take()
                            .ok_or_else(|| anyhow::anyhow!("archive member {} extracted twice", members[member].name()))
                    },
                )?
            };
            if let Some((session, key)) = &session
                && let Ok(bytes) = serde_json::to_vec(&(&pulled, &causes))
            {
                session.record(*key, &bytes);
            }
            (pulled, causes)
        };
        if why_load {
            for &(member, reason) in &causes {
                println!(
                    "'{}' caused load of {}",
                    diagnostic_symbol(names[reason].bytes, demangle),
                    members[member].name()
                );
            }
        }
        if let Some((session, _)) = session {
            session.save();
        }
        pulled
    };
    // Preserve definition-read order through parallel materialization. Original
    // file ordinals separately control section placement for interleaved inputs.
    let mut members: Vec<_> = members.into_iter().map(Some).collect();
    let take = |i: usize| members[i].take().expect("selected member once");
    let selected: Vec<_> = if read_order.is_some() {
        load_order.iter().filter_map(|&i| i.checked_sub(eager)).map(take).collect()
    } else {
        // Preserve the exact iterator length and single allocation of the
        // ordinary archive-suffix path.
        load_order.iter().copied().map(take).collect()
    };
    let remaining: Vec<_> = members.into_iter().flatten().collect();
    if let Some(read_order) = &read_order {
        let mut ordinals = vec![0; eager + selected.len() + remaining.len()];
        for (rank, &node) in read_order.iter().enumerate() {
            ordinals[node] = u32::try_from(rank + 1)?;
        }
        let mut original: Vec<_> = std::mem::take(objects).into_iter().map(Some).collect();
        let mut selected = par_collect_ok(selected.into_par_iter().map(ArchiveMember::materialize))?.into_iter();
        objects.extend(load_order.into_iter().map(|node| {
            let mut object = if node < eager { original[node].take().unwrap() } else { selected.next().unwrap() };
            object.layout_order = ordinals[node];
            object
        }));
        return Ok(remaining);
    }
    if selected.iter().all(|member| matches!(member, ArchiveMember::Parsed(_))) {
        for member in selected {
            objects.push(member.materialize()?);
        }
    } else {
        objects.extend(par_collect_ok(selected.into_par_iter().map(ArchiveMember::materialize))?);
    }
    Ok(remaining)
}

#[expect(clippy::wildcard_enum_match_arm)]
pub fn load_archive<'link>(
    input_context: &InputContext<'link>,
    path: &std::path::Path,
    data: &'link [u8],
    whole_archive: bool,
    objc_load: bool,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<LoadedInput<'link>> {
    let thin = data.starts_with(bald_ar::THIN_MAGIC);
    let name = input_context.storage().retain(bald_input_file_name::of_path(path).into_owned()).as_str();
    let mut members = archive::parse_archive_at_path(input_context, name, path, data, thin)?;
    let mut has_bitcode = false;
    members.retain(|member| {
        let bitcode = bald_llvm_lto::is_bitcode(member.data);
        has_bitcode |= bitcode;
        let supported = bitcode || bald_macho_read::filetype(member.data) == bald_macho_types::MH_OBJECT;
        if !supported && whole_archive {
            diagnostics.warn(format_args!("{}: archive member is not a 64-bit Mach-O object", member.name));
        }
        supported
    });
    let source_order =
        if has_bitcode { members.iter().map(|member| member.data.as_ptr() as usize).collect() } else { Vec::new() };
    let (bitcode, macho): (Vec<_>, Vec<_>) =
        members.into_iter().partition(|member| bald_llvm_lto::is_bitcode(member.data));
    let bitcode: Vec<(String, Option<String>, &'link [u8])> = bitcode
        .into_iter()
        .map(|member| {
            let (shown, identifier) = match archive::lto::parts(member.name, name.len()) {
                Some((archive, member, offset)) => (
                    archive::lto::display(archive, member),
                    Some(archive::lto::format(archive, member, offset, archive::lto::Port::Macho)),
                ),
                None => (member.name.to_string(), None),
            };
            (shown, identifier, member.data)
        })
        .collect();
    // A Rust rlib is a crate on the dependency graph, and a link needs
    // nearly all of its codegen units, so scanning its members' symbols
    // before parsing the selected ones parses them twice. Parse it outright.
    let rlib = path.extension().is_some_and(|extension| extension == "rlib");
    if bitcode.is_empty()
        && !whole_archive
        && !objc_load
        && !rlib
        && bald_performance_policy::macho::PRODUCTION.lazy_archive_symbols(macho.len())
    {
        return Ok(LoadedInput::Archive(par_collect_ok(
            macho.into_par_iter().map(|member| ArchiveMember::scan(member.name.to_string(), member.data)),
        )?));
    }
    // Retain the eager fast path for valid dense archives. Failed members
    // can still supply lazy names, but demanded/forced providers must parse.
    let parsed = par_collect_ok(macho.into_par_iter().map(|member| {
        match macho_input::parse_bytes(member.name.to_string(), member.data) {
            Ok(object) => Ok(ArchiveMember::Parsed(object)),
            Err(error) => {
                if whole_archive || (objc_load && has_objc_sections(member.data)?) {
                    return Err(error.into_anyhow());
                }
                ArchiveMember::scan(member.name.to_string(), member.data)
            }
        }
    }))?;
    let (mut forced, members) = if whole_archive || objc_load {
        let mut forced = Vec::new();
        let mut members = Vec::new();
        for member in parsed {
            match member {
                ArchiveMember::Parsed(object) if whole_archive || has_objc_definitions(&object) => {
                    forced.push(object);
                }
                other => members.push(other),
            }
        }
        (forced, members)
    } else {
        (Vec::new(), parsed)
    };
    if objc_load && !whole_archive {
        forced.sort_by_key(|object| !has_objc_class(object));
    }
    if !bitcode.is_empty() {
        return Ok(LoadedInput::ArchiveBitcode { source_order, forced, members, bitcode, whole: whole_archive });
    }
    if whole_archive {
        return Ok(LoadedInput::WholeArchive(forced));
    }
    if objc_load {
        return Ok(LoadedInput::ObjcArchive(forced, members));
    }
    Ok(LoadedInput::Archive(members))
}

/// -ObjC extracts class and category definitions, and Swift code (any
/// `__TEXT,__swift*` section), as ld64 and lld do. Selector strings, image
/// info and CFStrings alone do not define either and must remain lazy.
fn has_objc_class(object: &macho_input::MachoObject<'_>) -> bool {
    object
        .symbols
        .iter()
        .any(|symbol| symbol.is_defined_sect() && object.sym_name(symbol).starts_with(b"_OBJC_CLASS_$_"))
}
fn has_objc_definitions(object: &macho_input::MachoObject<'_>) -> bool {
    has_objc_class(object)
        || object.sections.iter().any(|section| {
            matches!(section.sectname.as_str(), "__objc_classlist" | "__objc_catlist")
                || (section.in_segment(bald_macho_types::Segment::Text) && section.sectname.starts_with("__swift"))
        })
}

// Only needed when full parsing failed: decide whether -ObjC selected the
// corrupt provider without interpreting its relocations. Bounds-check every
// section against its owning command, not the rest of the file.
fn has_objc_sections(data: &[u8]) -> Result<bool> {
    use bald_macho_read::{command_iter, read_at};
    use bald_macho_types::{LC_SEGMENT_64, MachHeader64, Section64, SegmentCommand64};
    let header: MachHeader64 = read_at(data, 0, "Mach-O header")?;
    for (_, command, bytes) in command_iter(data, &header)? {
        if command.cmd != LC_SEGMENT_64 {
            continue;
        }
        let segment: SegmentCommand64 = read_at(bytes, 0, "segment")?;
        for i in 0..segment.nsects as usize {
            let section: Section64 = read_at(bytes, 72 + i * 80, "section")?;
            let end = section.sectname.iter().position(|&b| b == 0).unwrap_or(16);
            let name = &section.sectname[..end];
            if matches!(name, b"__objc_classlist" | b"__objc_catlist")
                || (section.segname.starts_with(b"__TEXT\0") && name.starts_with(b"__swift"))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
