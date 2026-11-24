use anyhow::{Context, Result};
use bald_archive_extract as archive_extract;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use rayon::prelude::*;
use std::borrow::Cow;
use std::sync::Arc;

use bald_pe_driver_lto::lto;
use bald_pe_extract_types::{
    ArchiveSymbols, ExportRoots, ExtractionCache, ParsedCoff, PlannedSymbols, cached_archive_symbols,
    cached_archive_symbols_all,
};
mod command_line;
mod export_roots;
use bald_pe_extract_scan::providers as gnu;
mod runtime;
pub struct Input<'ctx, 'lto, 'a> {
    pub paths: &'ctx [std::path::PathBuf],
    pub datas: &'ctx [&'a [u8]],
    pub entry: &'ctx str,
    pub exports: ExportRoots<'ctx>,
    pub objects: Vec<ParsedCoff<'a>>,
    pub cache: &'ctx mut ExtractionCache<'a>,
    pub lto: &'ctx mut lto::Lto<'lto, 'a>,
    pub phase: &'ctx mut dyn FnMut(&str),
}
pub fn extract<'a>(input: Input<'_, '_, 'a>) -> Result<(Vec<ParsedCoff<'a>>, Vec<coff_archive::ShortImport>)> {
    let Input { paths, datas, entry, exports, mut objects, cache, lto, phase } = input;
    let ExtractionCache {
        names,
        scan_groups,
        gnu_member_events,
        gnu_export_slots,
        eager_imports,
        optional_roots,
        optional_gc_roots,
        retained_native_members,
        script_defined,
        object_slots,
        definers: ar_index,
        definer_ranks,
        archives,
        symbols: symbol_cache,
        objects: cached_objects,
        rewrite_member,
        missing_definers,
        pending_export_mangles,
        active_alias_targets,
        ..
    } = cache;
    active_alias_targets.clear();
    let mut imports = eager_imports.clone();
    // The public and `__imp_` name IDs of each selected import.
    let mut import_ids: Vec<(usize, usize)> = imports
        .iter()
        .map(|import| {
            let slot = names.intern_owned([b"__imp_".as_slice(), import.name.as_slice()].concat());
            let public = if import.import_type == coff_archive::IMPORT_TYPE_DATA {
                slot
            } else {
                names.intern(import.name.as_slice())
            };
            (public, slot)
        })
        .collect();
    // Cache compact symbol IDs once per object. Repeated reachability rounds
    // must not clone and rehash every long C++ name in the corpus.
    let keyed: Vec<_> =
        objects.iter().zip(object_slots.iter()).map(|(object, &slot)| (object.as_ref(), (slot, u64::MAX))).collect();
    let mut summaries = cached_archive_symbols_all(&keyed, names, symbol_cache, exports.gnu);
    let eager_count = summaries.len();
    let slots: Cow<'_, [usize]> = if retained_native_members.is_empty() {
        Cow::Borrowed(object_slots)
    } else {
        let mut slots = object_slots.clone();
        for (loc, object) in retained_native_members.iter() {
            cached_objects.insert(*loc, object.clone());
            summaries.push(cached_archive_symbols(object, *loc, names, symbol_cache, exports.gnu));
            slots.push(loc.0);
            objects.push(object.clone());
        }
        Cow::Owned(slots)
    };
    // Generated definitions and alias references stand for the command
    // line that caused them, before an appended synthetic input slot. That
    // covers LTO output (named without `<...>` in ld.lld mode) and every
    // linker-synthesized `<...>` input: GNU data auto-import's
    // `<auto-import>` aliases must reach the import library member they
    // name as a command-line reference would, not after every archive.
    let definition_slots: Vec<usize> = (slots.iter())
        .map(|&slot| {
            let generated =
                lto.is_generated(datas[slot]) || paths[slot].as_os_str().as_encoded_bytes().starts_with(b"<");
            if generated { 0 } else { slot }
        })
        .collect();
    // GNU ld treats a weak external as no definition and pulls a member that
    // defines the name; only lld-link lets the alias keep the member out.
    let weak_defined = if !exports.gnu {
        weak_definitions(&objects, &summaries, &definition_slots, &slots, ar_index, names)
    } else {
        Vec::new()
    };
    phase("pe-archive-names");
    // A command-line local export is the same liveness root as an embedded
    // `.drectve` export. Forwarders name another DLL and therefore pull no
    // local member.
    *pending_export_mangles = false;
    let mut command_exports: Option<Vec<(usize, Cow<'_, [u8]>)>> = Some(
        exports
            .requests
            .iter()
            .filter_map(bald_pe_extract_types::explicit_local_export_target)
            .map(|name| (names.intern(name), Cow::Borrowed(name)))
            .collect(),
    );
    let mut export_roots = if exports.gnu { command_exports.take().unwrap() } else { Vec::new() };
    // `/ALTERNATENAME:from=to` is a weak fallback, not an eager reference to
    // `to`: first give `from` every chance to resolve normally. Only after the
    // ordinary archive fixpoint stalls do unresolved roots activate their
    // alternate targets. A pulled target can bring in more directives, and
    // aliases can chain, so alternate roots themselves form an outer fixpoint.
    let mut alternate_roots = export_roots::Ordered::default();
    let mut pending_optional = (!optional_roots.is_empty())
        .then(|| optional_roots.iter().map(|name| (names.intern(name), name)).collect::<Vec<_>>());
    let mut export_scanned = 0;
    let mut decorated_roots = export_roots::Ordered::default();
    // The archive index is untrusted metadata: a corrupt index can claim that
    // a member defines a name its payload does not. Remember both the selected
    // location and the triggering claim across outer fixpoint rounds, or the
    // same lying member is appended again each time extraction restarts.
    let mut loaded_archive_members: rustc_hash::FxHashSet<(usize, u64)> =
        imports.iter().map(|import| import.member).chain(retained_native_members.iter().map(|(loc, _)| *loc)).collect();
    let mut archive_claims: rustc_hash::FxHashSet<usize> = Default::default();
    let mut previous_state: Option<archive_extract::IdState> = None;
    let keep_out: rustc_hash::FxHashSet<usize> =
        (weak_defined.iter().copied()).chain(import_ids.iter().flat_map(|&(public, slot)| [public, slot])).collect();
    let mut gnu = exports
        .gnu
        .then(|| {
            gnu::Providers::new(
                paths,
                scan_groups,
                archives,
                names,
                &summaries[..eager_count],
                &definition_slots,
                ar_index,
            )
        })
        .transpose()?;
    if let Some(gnu) = &mut gnu {
        if exports.auto_import {
            gnu.auto_imports(bald_pe_extract_types::auto_import::aliases(names), ar_index);
        }
        gnu.restore_events(gnu_member_events);
        for (index, (loc, object)) in retained_native_members.iter().enumerate() {
            let arrival = gnu.key(loc.0, object.origin.load_order()).0;
            gnu.references_at(&summaries[eager_count + index], loc.0, arrival);
        }
    }
    let gnu_exports =
        if let Some(g) = &gnu {
            let ids = export_roots::gnu(
                &export_roots,
                exports,
                names,
                ar_index,
                &objects,
                &summaries,
                (missing_definers, pending_export_mangles),
            );
            let entry = names.intern(entry.as_bytes());
            g.reference_at(entry, 0);
            ids.into_iter()
                .zip(
                    exports.requests.iter().enumerate().filter_map(|(i, request)| {
                        bald_pe_extract_types::explicit_local_export_target(request).map(|_| i)
                    }),
                )
                .map(|(id, position)| {
                    let event = g.event(gnu_export_slots.get(position).copied().unwrap_or(0));
                    g.reference_at(id, event);
                    (event, id, false)
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
    let initial_definers = gnu.as_ref().map(|g| g.initial(ar_index));
    let command_line_roots = command_line::roots(
        command_line::Inputs {
            summaries: &summaries[..eager_count],
            slots: object_slots,
            definition_slots: &definition_slots,
            definers: initial_definers.as_deref().unwrap_or(ar_index),
            ranks: definer_ranks,
            archives,
            symbol_count: names.symbol_count(),
            by_name: !exports.gnu,
        },
        |id| keep_out.contains(&id),
    );
    // Members already considered for speculative parsing.
    let mut speculated: rustc_hash::FxHashSet<(usize, u64)> = Default::default();
    // Thin members are files of their own: read them ahead in parallel too,
    // unless a dependency report or --verbose records reads in their order
    // (cache notes are sorted when stored).
    let context = lto.input_context();
    let thin_ahead = !context.record_dependencies && !context.verbose();
    let mut runtime_checked = exports.gnu;
    let mut runtime_roots = Vec::new();
    loop {
        if !runtime_checked
            && lto.has_ir()
            && let Some(roots) = runtime::roots(paths, archives, names, ar_index, lto, &objects)?
        {
            runtime_checked = true;
            runtime_roots = roots;
        }
        let mut eager = bald_archive_providers::Symbols::default();
        // A selected short-import member defines both its public spelling and
        // the `__imp_` IAT spelling for subsequent fixpoint rounds.
        for &(public, indirect) in &import_ids {
            eager.defined.extend([public, indirect]);
        }
        eager.defined.extend(archive_claims.iter().cloned());
        eager.defined.extend(weak_defined.iter().copied());
        eager.defined.extend(script_defined.iter().map(|name| names.intern(name)));
        // The entry is a root even if no object references it (test frameworks
        // routinely ship main in a static library).
        eager.undefined.push(names.intern(entry.as_bytes()));
        eager.undefined.push(names.intern(if exports.i386 { b"__load_config_used" } else { b"_load_config_used" }));
        eager.undefined.extend(decorated_roots.ordered.iter().copied());
        if !exports.gnu {
            eager.undefined.extend(alternate_roots.ordered.iter().copied());
        }
        eager.undefined.extend(runtime_roots.iter().copied());

        // Snapshot shared summaries so the loader can append newly selected
        // members without copying millions of IDs on every fixpoint restart.
        // Alias activation only adds roots against the same archive index.
        // Continue the completed graph instead of rebuilding every loaded
        // member's definitions and references. Default-library discovery calls
        // this function anew, so entry changes and new definers still restart.
        // A malformed index can lie about definitions; preserve the original
        // full restart and claim handling for that case.
        let previous = previous_state.take().filter(|state| state.can_extend());
        let initial = if previous.is_some() { Vec::new() } else { summaries.clone() };
        if !exports.gnu {
            eager.defined.extend(
                initial
                    .iter()
                    .skip(eager_count)
                    .flat_map(|symbols| symbols.weak_ids.get().into_iter().flatten().copied()),
            );
        }
        let defined =
            initial.iter().flat_map(|symbols| symbols.defined.iter().copied()).chain(eager.defined.iter().copied());
        // A restart replays the command line's queue, then the members
        // selected so far; continuation has nothing new to replay.
        let (command_line, selected) = match initial.get(eager_count..) {
            Some(selected) => (&command_line_roots[..], selected),
            None => (&[][..], &[][..]),
        };
        let roots = (command_line.iter().copied())
            .chain((selected.iter()).flat_map(|symbols| symbols.undefined.iter().map(|&id| (id, false))))
            .chain(eager.undefined.iter().copied().map(|id| (id, false)));
        let state = match previous {
            Some(state) => state,
            None => archive_extract::IdState::new(names.symbol_count())?,
        };
        let gnu_reads = gnu.as_ref().map(|g| {
            let timed: Vec<_> = gnu_exports
                .iter()
                .copied()
                .chain(alternate_roots.ordered.iter().map(|&id| (g.reference(id), id, false)))
                .collect();
            bald_pe_extract_scan::events::Reads::new(
                g,
                &initial,
                (&slots, &objects, &definition_slots, eager_count),
                &eager,
                command_line,
                &timed,
            )
        });
        let definer = |id| {
            let member = gnu.as_ref().map_or_else(|| ar_index.get(id).copied().flatten(), |g| g.resolve(id, ar_index));
            if member.is_none() {
                missing_definers.insert(id);
            }
            member
        };
        let load = |loc: (usize, u64), reason: &usize, frontier: &archive_extract::Frontier<'_>| {
            archive_claims.insert(*reason);
            if !loaded_archive_members.insert(loc) {
                return Ok(Arc::new(ArchiveSymbols { defined: vec![*reason], ..Default::default() }));
            }
            if rayon::current_num_threads() > 1
                && !cached_objects.contains_key(&loc)
                && archives.get(&loc.0).and_then(|archive| archive.member(loc.1)).is_some_and(|member| {
                    matches!(member, coff_archive::Member::Coff(_))
                        || thin_ahead && matches!(member, coff_archive::Member::Thin(_))
                })
                && speculated.insert(loc)
            {
                let seeds =
                    std::iter::once(loc).chain(frontier.pending().filter_map(|id| ar_index.get(id).copied().flatten()));
                let mut level: Vec<_> = seeds.filter(|&key| key == loc || speculated.insert(key)).collect();
                // Parse, level by level and in parallel, what selection
                // can reach from here: members the pending names pull,
                // then members their references pull, skipping names
                // already defined. Selection, symbol interning and
                // directive order remain serial. Errors in speculative
                // members are ignored here; a selected malformed member
                // is parsed normally below and reports the diagnostic.
                let known = &*names;
                let loaded = &loaded_archive_members;
                while !level.is_empty() {
                    let parsed: Vec<_> = level
                        .par_iter()
                        .filter(|&&key| !cached_objects.contains_key(&key))
                        .filter_map(|&key| {
                            let (name, bytes, thin) =
                                speculative_member(archives, paths, key, thin_ahead, context, *rewrite_member)?;
                            let mut object = coff::CoffObject::parse(name, bytes).ok()?;
                            if exports.gnu {
                                object.retain_gnu_directives();
                            }
                            let planned = PlannedSymbols::new(&object, known, exports.gnu);
                            let mut next: Vec<_> = planned
                                .known_references()
                                .filter(|&id| !frontier.is_defined(id))
                                .filter_map(|id| ar_index.get(id).copied().flatten())
                                .filter(|member| !loaded.contains(member))
                                .collect();
                            next.sort_unstable();
                            next.dedup();
                            Some((key, Arc::new(object), planned, next, thin))
                        })
                        .collect();
                    level.clear();
                    for (key, object, planned, next, thin) in parsed {
                        if let Some((path, raw)) = thin {
                            lto.adopt_thin(path, raw);
                        }
                        cached_objects.insert(key, object);
                        symbol_cache.planned.insert(key, planned);
                        level.extend(next.into_iter().filter(|&key| speculated.insert(key)));
                    }
                }
            }
            let members = &archives[&loc.0].members;
            let member =
                members.binary_search_by_key(&loc.1, |(offset, _)| *offset).ok().map(|index| &members[index].1);
            let (bytes, thin_path) = match member {
                Some(coff_archive::Member::Coff(bytes)) => (*bytes, None),
                Some(coff_archive::Member::Import(bytes)) => {
                    // Import libraries take part in the same lazy, ordered
                    // archive resolution as object members, so the first
                    // archive's index picks the DLL when two import
                    // libraries export the same name.
                    let mut import = coff_archive::parse_short_import(bytes)?;
                    import.library = bald_input_file_name::of_path(&paths[loc.0]).into_owned();
                    import.member = (loc.0, loc.1);
                    let public = names.intern(import.name.as_slice());
                    let indirect = names.intern_owned([b"__imp_".as_slice(), import.name.as_slice()].concat());
                    imports.push(import);
                    import_ids.push((public, indirect));
                    return Ok(Arc::new(ArchiveSymbols {
                        defined: vec![*reason, public, indirect],
                        ..Default::default()
                    }));
                }
                Some(coff_archive::Member::Thin(_)) => {
                    let (path, _) = archives[&loc.0].thin_member(&paths[loc.0], loc.1).context("thin member")?;
                    let bytes = lto.load_thin(&path).with_context(|| {
                        format!("cannot read thin archive member {} from {}", path.display(), paths[loc.0].display())
                    })?;
                    let bytes = rewrite_member.and_then(|rewrite| rewrite(bytes)).unwrap_or(bytes);
                    (bytes, Some(path))
                }
                Some(coff_archive::Member::Meta) | None => anyhow::bail!(
                    "{}: archive index names missing member at {:#x}",
                    bald_input_file_name::of_path(&paths[loc.0]),
                    loc.1
                ),
            };
            let length = if archives[&loc.0].lazy_object {
                0
            } else {
                u32::try_from(bald_input_file_name::of_path(&paths[loc.0]).len())?
            };
            let rank = u32::try_from(loc.0)?;
            let arrival = gnu.as_ref().map_or(0, |gnu| gnu.loaded(frontier.event()));
            let object = if let Some(object) = cached_objects.get_mut(&loc) {
                set_origin(object, length, rank, arrival);
                object.clone()
            } else {
                let name = match thin_path {
                    Some(_) => archives[&loc.0].thin_member(&paths[loc.0], loc.1).context("thin member")?.1,
                    None => archives[&loc.0].object_name(&paths[loc.0], loc.1),
                };
                let archive = &archives[&loc.0];
                let mut object = if archive.lazy_object {
                    lto.parse(name, bytes)?
                } else {
                    lto.parse_archive(name, bytes, &paths[loc.0], datas[loc.0], loc.1)?
                };
                set_origin(&mut object, length, rank, arrival);
                cached_objects.insert(loc, object.clone());
                object
            };
            let symbols = cached_archive_symbols(&object, loc, names, symbol_cache, exports.gnu);
            if !exports.gnu && !symbols.weak_indices.is_empty() {
                // A newly loaded weak alias replaces a lazy name, preventing
                // later references from queuing its earlier archive provider.
                symbols.weak_ids.get_or_init(|| {
                    symbols.weak_indices.iter().map(|&i| names.intern(object.symbol_name(&object.symbols[i]))).collect()
                });
            }
            let selected = symbols.clone();
            if let Some(gnu) = &gnu {
                gnu.references_at(&symbols, loc.0, frontier.event());
            }
            summaries.push(symbols);
            objects.push(object);
            Ok(selected)
        };
        let (_, mut live_state) = if let Some(gnu) = &gnu {
            bald_pe_extract_scan::walk::extend(state, gnu_reads.unwrap(), definer, load, |loc, id| {
                gnu.arrival(id, loc.0)
            })
        } else {
            archive_extract::extend_ids_with_state(state, defined, roots, definer, load)
        }?;
        // Both public and IAT spellings of a selected short import enter the
        // queue's definition set immediately, just like ordinary COFF symbols.
        // Decorated exports and directive aliases can require another pass.

        // A normal archive walk may have selected the first IR input. Run
        // its speculative roots before any LTO/code generation is allowed.
        if !runtime_checked
            && lto.has_ir()
            && let Some(roots) = runtime::roots(paths, archives, names, ar_index, lto, &objects)?
        {
            runtime_checked = true;
            runtime_roots = roots;
            if !runtime_roots.is_empty() {
                previous_state = Some(live_state);
                continue;
            }
        }
        // Exports are resolved only after the inputs and their references.
        for (object, symbols) in objects.iter().zip(&summaries).skip(export_scanned) {
            if symbols.exports {
                for target in
                    object.export_directives(false).filter_map(bald_pe_extract_types::coff_local_export_target)
                {
                    export_roots.push((names.intern(target), Cow::Owned(target.to_vec())));
                }
            }
        }
        export_scanned = objects.len();
        if let Some(command) = command_exports.take() {
            if export_roots.is_empty() {
                export_roots = command;
            } else {
                export_roots.extend(command);
            }
        }
        let mut alternate_names = coff::alternate_names(
            objects
                .iter()
                .zip(&summaries)
                .filter(|(_, symbols)| symbols.alternate_names)
                .map(|(object, _)| object.as_ref()),
        )?;
        if !exports.gnu {
            alternate_names.sort_unstable_by(|a, b| a.0.cmp(b.0));
        }
        if pending_optional.is_none() && alternate_names.is_empty() && (exports.gnu || export_roots.is_empty()) {
            break;
        }

        // Normal extraction has stalled. Activate fallbacks only for names
        // that are genuinely referenced and still undefined. A COFF weak
        // external already carries its own auxiliary fallback and takes
        // precedence over a directive alias for the same public name.
        let mut coff_weak: rustc_hash::FxHashSet<usize> = Default::default();
        for (object, symbols) in objects.iter().zip(&summaries) {
            coff_weak.extend(symbols.weak_ids.get_or_init(|| {
                (symbols.weak_indices.iter())
                    .map(|&index| names.intern(object.symbol_name(&object.symbols[index])))
                    .collect()
            }));
        }
        // LLD queues all native export roots before applying alternates,
        // in the same task-queue round (including decorated exports).
        let mut added = if !exports.gnu {
            export_roots::activate(
                &export_roots,
                exports,
                export_roots::Candidates {
                    names,
                    index: ar_index,
                    state: &mut live_state,
                    claims: &archive_claims,
                    weak: &coff_weak,
                    aliases: &alternate_names,
                },
                missing_definers,
                &mut decorated_roots,
                pending_export_mangles,
            )?
        } else {
            false
        };
        for &(from, to) in &alternate_names {
            let from = names.intern(from);
            let to = names.intern(to);
            let requested =
                live_state.referenced_undefined(from) && !archive_claims.contains(&from) && !coff_weak.contains(&from);
            if requested {
                active_alias_targets.insert(to);
            }
            if requested && !live_state.is_defined(to) && !archive_claims.contains(&to) && alternate_roots.insert(to) {
                if let Some(g) = &gnu {
                    g.reference_at(to, g.reference(from));
                }
                added = true;
            }
        }
        if !added {
            if let Some(optional) = pending_optional.take() {
                for (id, name) in optional {
                    if !live_state.is_defined(id) {
                        optional_gc_roots.insert(name.clone());
                    }
                    alternate_roots.insert(id);
                }
            } else {
                break;
            }
        }
        // The old full restart supplies these claims as eager definitions.
        // Apply them before deciding whether continuation is safe: COFF weak
        // aliases can legitimately omit their index spelling from definitions.
        live_state.add_definitions(archive_claims.iter().copied())?;
        previous_state = Some(live_state);
    }
    if let Some(gnu) = &gnu {
        let arrival = |object: &ParsedCoff<'_>| gnu.key(object.origin.rank() as usize, object.origin.load_order());
        if objects.windows(2).any(|pair| arrival(&pair[0]) > arrival(&pair[1])) {
            objects.sort_by_key(arrival);
        }
        gnu.restore_events(gnu_member_events);
    }
    phase("pe-archive-extract");
    Ok((objects, imports))
}

/// The names the input objects' weak externals satisfy for lld-link's
/// archive extraction. lld-link pulls no member for a name an object already gives a
/// weak alias, even when another object references it strongly. Only when
/// both the strong reference and the defining archive precede the first weak
/// alias on the command line was the member already queued.
fn weak_definitions(
    objects: &[ParsedCoff<'_>],
    summaries: &[Arc<ArchiveSymbols>],
    slots: &[usize],
    reference_slots: &[usize],
    definers: &[Option<(usize, u64)>],
    names: &mut bald_pe_extract_types::names::ArchiveNames<'_>,
) -> Vec<usize> {
    // Each weak name's earliest command-line position.
    let mut first_weak: rustc_hash::FxHashMap<usize, usize> = Default::default();
    for ((object, symbols), &slot) in objects.iter().zip(summaries).zip(slots) {
        if symbols.weak_indices.is_empty() {
            continue;
        }
        let ids = symbols.weak_ids.get_or_init(|| {
            (symbols.weak_indices.iter())
                .map(|&index| names.intern(object.symbol_name(&object.symbols[index])))
                .collect()
        });
        for &id in ids {
            first_weak.entry(id).and_modify(|first| *first = (*first).min(slot)).or_insert(slot);
        }
    }
    if first_weak.is_empty() {
        return Vec::new();
    }
    for ((object, symbols), &slot) in objects.iter().zip(summaries).zip(reference_slots) {
        // Members committed before codegen loaded after the command line;
        // their archive slot is not the arrival of their undefineds.
        // A generated object's definitions stand for the original IR, but
        // its newly emitted references arrive after the native weak aliases.
        if object.origin.archive_name_len() != 0 {
            continue;
        }
        for id in &symbols.undefined {
            if let Some(&weak) = first_weak.get(id)
                && let Some((archive, _)) = definers.get(*id).copied().flatten()
                && slot.max(archive) < weak
            {
                first_weak.remove(id);
            }
        }
    }
    first_weak.into_keys().collect()
}

/// A regular COFF archive member's bytes: the members speculation parses.
/// Selection itself loads imports and thin or bitcode members, and reparses a
/// malformed object to report its diagnostic.
/// A member's name and bytes for a speculative parse, named as its load
/// names it; for a thin member (read only when `thin`), also its path and
/// unrewritten bytes, which its load then takes rather than read it again.
type Speculated<'a> = (String, &'a [u8], Option<(std::path::PathBuf, &'a [u8])>);

fn speculative_member<'a>(
    archives: &rustc_hash::FxHashMap<usize, bald_pe_extract_types::CachedArchive<'a>>,
    paths: &[std::path::PathBuf],
    key: (usize, u64),
    thin: bool,
    context: &bald_input_load::InputContext<'a>,
    rewrite: Option<&bald_pe_extract_types::MemberRewrite<'a>>,
) -> Option<Speculated<'a>> {
    let archive = archives.get(&key.0)?;
    match archive.member(key.1)? {
        coff_archive::Member::Coff(bytes) => Some((archive.object_name(&paths[key.0], key.1), bytes, None)),
        coff_archive::Member::Thin(_) if thin => {
            let (path, name) = archive.thin_member(&paths[key.0], key.1)?;
            let raw = bald_input_load::mmap_input(context, &path).ok()?;
            Some((name, rewrite.and_then(|rewrite| rewrite(raw)).unwrap_or(raw), Some((path, raw))))
        }
        coff_archive::Member::Thin(_) | coff_archive::Member::Import(_) | coff_archive::Member::Meta => None,
    }
}

fn set_origin(object: &mut ParsedCoff<'_>, length: u32, rank: u32, arrival: u32) {
    if object.origin.archive_name_len() != length
        || object.origin.rank() != rank
        || arrival != 0 && object.origin.load_order() != arrival
    {
        let mut origin = object.origin.with_archive_name_len(length).with_rank(rank);
        if arrival != 0 {
            origin = origin.with_load_order(arrival, true);
        }
        Arc::make_mut(object).origin = origin;
    }
}
