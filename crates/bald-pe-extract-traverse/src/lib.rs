use anyhow::{Context, Result};
use bald_archive_extract as archive_extract;
use bald_coff as coff;
use bald_coff_archive as coff_archive;
use rayon::prelude::*;
use std::sync::Arc;

use bald_pe_driver_lto::lto;
use bald_pe_extract_types::{
    ArchiveSymbols, ExtractionCache, ParsedCoff, cached_archive_symbols, coff_local_export_target,
};
pub struct Input<'ctx, 'lto, 'a> {
    pub paths: &'ctx [std::path::PathBuf],
    pub datas: &'ctx [&'a [u8]],
    pub entry: &'ctx str,
    pub explicit_exports: &'ctx [String],
    pub objects: Vec<ParsedCoff<'a>>,
    pub cache: &'ctx mut ExtractionCache<'a>,
    pub lto: &'ctx mut lto::Lto<'lto, 'a>,
    pub phase: &'ctx mut dyn FnMut(&str),
}
pub fn extract<'a>(
    input: Input<'_, '_, 'a>,
) -> Result<(Vec<ParsedCoff<'a>>, Vec<coff_archive::ShortImport>)> {
    let Input {
        paths,
        datas,
        entry,
        explicit_exports,
        mut objects,
        cache,
        lto,
        phase,
    } = input;
    let ExtractionCache {
        names,
        prefetched_archives,
        object_slots,
        definers: ar_index,
        archives,
        summaries: cached_summaries,
        objects: cached_objects,
        missing_definers,
        ..
    } = cache;
    let mut imports: Vec<coff_archive::ShortImport> = Vec::new();
    // Cache compact symbol IDs once per object. Repeated reachability rounds
    // must not clone and rehash every long C++ name in the corpus.
    let mut summaries: Vec<_> = objects
        .iter()
        .zip(object_slots.iter())
        .map(|(object, &slot)| {
            cached_archive_symbols(object, (slot, u64::MAX), names, cached_summaries)
        })
        .collect();
    phase("pe-archive-names");
    // A command-line local export is the same liveness root as an embedded
    // `.drectve` export. Forwarders name another DLL and therefore pull no
    // local member.
    let export_roots: Vec<usize> = explicit_exports
        .iter()
        .filter_map(|spec| coff_local_export_target(spec.as_bytes()))
        .map(|name| names.intern(name))
        .collect();
    // `/ALTERNATENAME:from=to` is a weak fallback, not an eager reference to
    // `to`: first give `from` every chance to resolve normally. Only after the
    // ordinary archive fixpoint stalls do unresolved roots activate their
    // alternate targets. A pulled target can bring in more directives, and
    // aliases can chain, so alternate roots themselves form an outer fixpoint.
    let mut alternate_roots: rustc_hash::FxHashSet<usize> = Default::default();
    // The archive index is untrusted metadata: a corrupt index can claim that
    // a member defines a name its payload does not. Remember both the selected
    // location and the triggering claim across outer fixpoint rounds. Without
    // this, the same lying member is appended forever each time extraction is
    // restarted (the COFF fuzzer found exactly that with a mutated import).
    let mut loaded_archive_members: rustc_hash::FxHashSet<(usize, u64)> = Default::default();
    let mut archive_claims: rustc_hash::FxHashSet<usize> = Default::default();
    let mut previous_state: Option<archive_extract::IdState> = None;
    loop {
        let mut eager = bald_archive_providers::Symbols::default();
        // A selected short-import member defines both its public spelling and
        // the `__imp_` IAT spelling for subsequent fixpoint rounds.
        for import in &imports {
            eager.defined.push(names.intern(import.name.as_bytes()));
            eager
                .defined
                .push(names.intern_owned(format!("__imp_{}", import.name).into_bytes()));
        }
        eager.defined.extend(archive_claims.iter().cloned());
        // The entry is a root even if no object references it (test frameworks
        // routinely ship main in a static library).
        eager.undefined.push(names.intern(entry.as_bytes()));
        eager.undefined.push(names.intern(b"_load_config_used"));
        eager.undefined.extend(export_roots.iter().cloned());
        eager.undefined.extend(alternate_roots.iter().cloned());

        // Snapshot shared summaries so the loader can append newly selected
        // members without copying millions of IDs on every fixpoint restart.
        // Alias activation only adds roots against the same archive index.
        // Continue the completed graph instead of rebuilding every loaded
        // member's definitions and references. Default-library discovery calls
        // this function anew, so entry changes and new definers still restart.
        // A malformed index can lie about definitions; preserve the original
        // full restart and claim handling for that case.
        let previous = previous_state.take().filter(|state| state.can_extend());
        let initial = if previous.is_some() {
            Vec::new()
        } else {
            summaries.clone()
        };
        let defined = initial
            .iter()
            .flat_map(|symbols| symbols.defined.iter().copied())
            .chain(eager.defined);
        let roots = initial
            .iter()
            .flat_map(|symbols| symbols.undefined.iter().copied())
            .chain(eager.undefined);
        let state = match previous {
            Some(state) => state,
            None => archive_extract::IdState::new(names.symbol_count())?,
        };
        let (_, mut live_state) = archive_extract::extend_ids_with_state(
            state,
            defined,
            roots,
            |id| {
                let member = ar_index.get(id).copied().flatten();
                if member.is_none() {
                    missing_definers.insert(id);
                }
                member
            },
            |loc, reason| {
                archive_claims.insert(*reason);
                if !loaded_archive_members.insert(loc) {
                    return Ok(Arc::new(ArchiveSymbols {
                        defined: vec![*reason],
                        ..Default::default()
                    }));
                }
                let members = &archives[&loc.0].members;
                // Once an archive is actually needed, parse independent COFF
                // payloads in parallel. Selection, symbol interning and directive
                // order remain lazy and serial. Errors in unselected members are
                // ignored here; a selected malformed member is parsed normally
                // below and reports the original diagnostic.
                if (members.len() >= 128
                    || (members.len() >= 8 && datas[loc.0].len() >= 8 * 1024 * 1024))
                    && datas[loc.0].len() <= 512 * 1024 * 1024
                    && rayon::current_num_threads() > 1
                    && prefetched_archives.insert(loc.0)
                {
                    let parsed: Vec<_> = members
                        .par_iter()
                        .filter_map(|(offset, member)| {
                            let coff_archive::Member::Coff(bytes) = member else {
                                return None;
                            };
                            let key = (loc.0, *offset);
                            if cached_objects.contains_key(&key) {
                                return None;
                            }
                            coff::CoffObject::parse(
                                format!("{}(member at {:#x})", paths[loc.0].display(), offset),
                                bytes,
                            )
                            .ok()
                            .map(|object| (key, Arc::new(object)))
                        })
                        .collect();
                    cached_objects.extend(parsed);
                }
                let member = members
                    .binary_search_by_key(&loc.1, |(offset, _)| *offset)
                    .ok()
                    .map(|index| &members[index].1);
                match member {
                    Some(coff_archive::Member::Coff(bytes)) => {
                        let object = if let Some(object) = cached_objects.get(&loc) {
                            object.clone()
                        } else {
                            let object = lto.parse(
                                format!("{}(member at {:#x})", paths[loc.0].display(), loc.1),
                                bytes,
                            )?;
                            cached_objects.insert(loc, object.clone());
                            object
                        };
                        let symbols = cached_archive_symbols(&object, loc, names, cached_summaries);
                        let selected = symbols.clone();
                        summaries.push(symbols);
                        objects.push(object);
                        Ok(selected)
                    }
                    Some(coff_archive::Member::Import(bytes)) => {
                        // Import libraries participate in the same lazy, ordered
                        // archive resolution as regular object members. Recording
                        // every short-import member up front made a later DLL win
                        // when two libraries exported the same name, even though
                        // the first archive's symbol index was selected.
                        let import = coff_archive::parse_short_import(bytes)?;
                        let public = names.intern(import.name.as_bytes());
                        let indirect =
                            names.intern_owned(format!("__imp_{}", import.name).into_bytes());
                        imports.push(import);
                        Ok(Arc::new(ArchiveSymbols {
                            defined: vec![*reason, public, indirect],
                            ..Default::default()
                        }))
                    }
                    Some(coff_archive::Member::Thin(name)) => {
                        let path = paths[loc.0]
                            .parent()
                            .unwrap_or_else(|| std::path::Path::new("."))
                            .join(name);
                        let bytes = lto.load_thin(&path).with_context(|| {
                            format!(
                                "cannot read thin archive member {} from {}",
                                path.display(),
                                paths[loc.0].display()
                            )
                        })?;
                        let object = if let Some(object) = cached_objects.get(&loc) {
                            object.clone()
                        } else {
                            let object = lto.parse(
                                format!("{}({})", paths[loc.0].display(), path.display()),
                                bytes,
                            )?;
                            cached_objects.insert(loc, object.clone());
                            object
                        };
                        let symbols = cached_archive_symbols(&object, loc, names, cached_summaries);
                        let selected = symbols.clone();
                        summaries.push(symbols);
                        objects.push(object);
                        Ok(selected)
                    }
                    Some(coff_archive::Member::Meta) | None => anyhow::bail!(
                        "{}: archive index names missing member at {:#x}",
                        paths[loc.0].display(),
                        loc.1
                    ),
                }
            },
        )?;
        // Both public and IAT spellings of a selected short import enter the
        // queue's definition set immediately, just like ordinary COFF symbols.
        // Only directive aliases can require another reachability pass.

        let alternate_names = coff::alternate_names(objects.iter().map(Arc::as_ref))?;
        if alternate_names.is_empty() {
            // Ordinary references and COFF weak fallbacks have already
            // participated in extraction; only directive aliases remain.
            break;
        }

        // Normal extraction has stalled. Activate fallbacks only for names
        // that are genuinely referenced and still undefined. A COFF weak
        // external already carries its own auxiliary fallback and takes
        // precedence over a directive alias for the same public name.
        let mut coff_weak: rustc_hash::FxHashSet<usize> = Default::default();
        for (object, symbols) in objects.iter().zip(&summaries) {
            for &index in &symbols.weak_indices {
                coff_weak.insert(names.intern(object.symbol_name(&object.symbols[index])));
            }
        }
        let mut added = false;
        for (from, to) in alternate_names {
            let from = names.intern(from);
            let to = names.intern(to);
            if live_state.referenced_undefined(from)
                && !archive_claims.contains(&from)
                && !coff_weak.contains(&from)
                && !live_state.is_defined(to)
                && !archive_claims.contains(&to)
                && alternate_roots.insert(to)
            {
                added = true;
            }
        }
        if !added {
            break;
        }
        // The old full restart supplies these claims as eager definitions.
        // Apply them before deciding whether continuation is safe: COFF weak
        // aliases can legitimately omit their index spelling from definitions.
        live_state.add_definitions(archive_claims.iter().copied())?;
        previous_state = Some(live_state);
    }
    phase("pe-archive-extract");
    Ok((objects, imports))
}
