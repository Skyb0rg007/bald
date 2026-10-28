use crate::{Roots, Selection};
use anyhow::{Context, Result};
use bald_input_materialize::PreParsed;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, GsymMeta, LazySym, ObjectFile};
use bald_performance_policy::extraction::PRODUCTION as EXTRACTION;
use bald_resolve_extract_chosen::Chosen;
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded};
use bald_resolve_extract_drain::DrainState;
use bald_resolve_extract_members::{MemberResolver, ResolvedMembers, resolve_lazy_members};
use bald_resolve_extract_queue::{Cause, QueueEntry};
use bald_resolve_extract_seeds::shadows::{DsoShadows, dso_shadows};
use bald_resolve_extract_seeds::{FileSeed, collect_eager_seeds};
use bald_resolve_extract_types::{
    ExtractionInput, ExtractionView, WhyExtract, WhyReferrer, eager_inputs,
};
use bald_resolve_extract_worklist::{
    HeldReferences, Worklist, apply_definitions, drop_defined_command_line_seeds,
    hold_as_needed_libraries, initial_choice, keeps_seed, queue_file_seeds, read_definitions,
    seed_command_line,
};
use bald_resolve_lazy_table::{LazyTable, build_lazy_table_query};
use bald_resolve_types::{name_confirm, name_hash};
use rayon::prelude::*;
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
#[derive(Default)]
struct CodegenSeeds<'link, 'table> {
    queue: Vec<QueueEntry<'table>>,
    causes: Vec<Cause<'link>>,
}
struct Pipeline<'a, 'link> {
    pre: Option<&'a PreParsed<'link>>,
    parsed_scheduled: &'a [AtomicBool],
    archive_bytes: usize,
    on_parsed: Option<&'a (dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&'a mut Vec<WhyExtract<'link>>>,
    chosen: &'a mut Chosen<'link>,
}
pub(super) fn select_live_inputs<'link, T: ExtractionInput<'link>>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    roots: Roots<'_>,
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Selection> {
    let expanded = bald_resolve_extract_expressions::prepare(
        files,
        roots.undefined,
        roots.expressions,
        |plan| {
            let mut reading = roots;
            reading.expressions = Some(plan);
            select_live_inputs(storage, files, reading, pre, None, None)
                .map(|selection| selection.live)
        },
    )?;
    let roots = Roots {
        expressions: expanded.as_ref().or(roots.expressions),
        ..roots
    };
    u32::try_from(files.len()).context("linker input count exceeds u32")?;
    let name_hash_keys = storage.name_hash().keys();
    let live = eager_inputs(files);
    if live.iter().all(|is_live| *is_live) {
        return Ok(Selection {
            live,
            order: Vec::new(),
            load_at: Vec::new(),
            arrivals: None,
        });
    }
    let Roots {
        undefined,
        expressions,
        definitions,
        forced,
        wrap,
        lto,
        ld_lld,
        keep_commons,
        skip_backward,
        skip_backward_from_dsos,
    } = roots;
    let mut wrap_rename = bald_resolve_types::build_wrap_rename(storage, wrap);
    if ld_lld {
        for name in wrap {
            wrap_rename.remove(name.as_bytes());
        }
    }
    let rename = |name: &[u8]| wrap_rename.get(name).copied();
    let mut wrap_queries = Vec::new();
    if ld_lld && !wrap.is_empty() {
        wrap_queries.extend_from_slice(undefined);
        for name in wrap {
            wrap_queries.push(name.clone().into());
            wrap_queries.push(format!("__wrap_{name}").into());
        }
    }
    if let Some(plan) = expressions.filter(|plan| !plan.reads.is_empty()) {
        if wrap_queries.is_empty() {
            wrap_queries.extend_from_slice(undefined);
        }
        wrap_queries.extend(plan.reads.iter().map(|read| read.name.clone()));
    }
    let query_undefined = if wrap_queries.is_empty() {
        undefined
    } else {
        &wrap_queries
    };
    let lazy_metadata = collect_lazy_metadata(files, pre);
    // GNU script definitions can query archive presence without a reference.
    // Otherwise the same all-input query union also bounds GNU extraction.
    let filter_queries = ld_lld || (definitions.is_empty() && forced.is_empty() && lto.count == 0);
    let mut lazy = build_lazy_table_query(
        name_hash_keys,
        files,
        &lazy_metadata,
        filter_queries.then_some({
            || {
                bald_resolve_queries::NameQueries::collect_if_worthwhile(
                    name_hash_keys,
                    files,
                    query_undefined,
                    &rename,
                    lazy_metadata.iter().map(|(_, count)| count).sum(),
                )
            }
        }),
    );
    // LLD wraps an existing lazy original even without a reference to it.
    // The original must exist: a wrapper-only archive is left unextracted.
    let mut wrapped_roots = Vec::new();
    if ld_lld && !wrap.is_empty() {
        wrapped_roots.extend_from_slice(undefined);
        for name in wrap {
            if lazy
                .entry(
                    name_hash(name.as_bytes()),
                    name_confirm(name_hash_keys, name.as_bytes()),
                    name.len(),
                )
                .is_some()
                || bald_resolve_extract_types::wrap::eager_original(files, name.as_bytes())
            {
                wrapped_roots.push(format!("__wrap_{name}").into());
            }
        }
    }
    let undefined = if wrapped_roots.is_empty() {
        undefined
    } else {
        &wrapped_roots
    };
    if ld_lld {
        lazy.choose_as_lld();
    }
    if skip_backward {
        lazy.skip_backward();
    }
    if skip_backward_from_dsos {
        lazy.skip_backward_from_dsos();
    }
    if keep_commons {
        lazy.keep_commons();
    }
    // Seed and lookup identities depend only on the input tables. Retain them
    // across ordered replay; only definition, demand and liveness state resets.
    let mut scan = DemandScan::for_candidates(name_hash_keys, files, &lazy);
    let mut file_seeds = collect_eager_seeds(
        name_hash_keys,
        files,
        &lazy,
        &rename,
        !wrap_rename.is_empty(),
        why.is_some(),
        scan.as_ref(),
    );
    if let Some(plan) = expressions {
        bald_resolve_extract_expressions::seed(
            storage,
            name_hash_keys,
            &lazy,
            &mut file_seeds,
            &plan.reads,
            why.is_some(),
        );
    }
    // The IR's own strong references extract what they did before the
    // plugin ran, even those code generation dropped or made weak.
    if lto.count != 0 {
        let seed = &mut file_seeds[lto.start];
        for name in lto.undefined {
            let name = rename(name.as_bytes()).unwrap_or(name.as_bytes());
            if let Some(target) = lazy.entry_by_name(name_hash_keys, name) {
                seed.queue
                    .push(QueueEntry::reference_from(&lazy, target, lto.start));
                if why.is_some() {
                    seed.names.push(storage.retain(name.to_vec()).as_slice());
                }
            }
        }
    }
    if let Some(scan) = &mut scan {
        let hits = file_seeds
            .iter_mut()
            .map(|seed| std::mem::take(&mut seed.demand_hits));
        scan.absorb(hits, &live);
    }
    let mut shadows = dso_shadows(
        name_hash_keys,
        &lazy,
        &file_seeds,
        (lto.start..lto.start + lto.count, lto.references),
        &rename,
    );
    if !ld_lld {
        for (name, position, provide) in definitions {
            let Some(target) = lazy.entry_by_name(name_hash_keys, name.as_slice()) else {
                continue;
            };
            let prior_definition = *provide
                && files.iter().take(target.as_match(&lazy).member.index()).any(|file| {
                    match file.extraction_view() {
                        ExtractionView::Object(object) => object.symbols[object.first_global..]
                            .iter().any(|symbol| !symbol.is_undef() && object.sym_name(symbol) == name.as_slice()),
                        ExtractionView::Summary { syms, lazy: false, .. } => syms.iter().any(|symbol| {
                            matches!(symbol, LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) if *n == name.as_slice())
                        }),
                        ExtractionView::Summary { .. } | ExtractionView::Dso(_) => false,
                    }
                });
            if prior_definition {
                continue;
            }
            if *position <= target.as_match(&lazy).member.index() {
                if let Some(seed) = file_seeds.get_mut(*position) {
                    seed.definitions
                        .push(bald_resolve_extract_seeds::DefinitionSeed::new(
                            target.as_match(&lazy),
                            bald_resolve_extract_queue::REAL_DEF,
                        ));
                }
            } else if *position < files.len() {
                shadows.regular_definition(target.key(), *position);
            }
        }
    }
    let mut codegen = CodegenSeeds::default();
    if !ld_lld && lto.count != 0 {
        let ir: std::collections::HashSet<usize> = lto
            .references
            .iter()
            .filter_map(|name| {
                let name = rename(name.as_bytes()).unwrap_or(name.as_bytes());
                lazy.entry_by_name(name_hash_keys, name)
                    .map(|entry| entry.key())
            })
            .collect();
        for (offset, seed) in file_seeds[lto.start..lto.start + lto.count]
            .iter_mut()
            .enumerate()
        {
            let index = lto.start + offset;
            let names = std::mem::take(&mut seed.names);
            let entries = std::mem::take(&mut seed.queue);
            for (slot, mut entry) in entries.into_iter().enumerate() {
                if entry.upgrade_common || ir.contains(&entry.entry.key()) {
                    seed.queue.push(entry);
                    if why.is_some() {
                        seed.names.push(names[slot]);
                    }
                } else if !shadows.hides(&entry, index, lazy.order()) {
                    // The original IR scan completes before GNU ld reads
                    // backend-generated references in its archive rescan.
                    entry.after_provider = true;
                    codegen.queue.push(entry);
                    codegen.causes.push((
                        names.get(slot).copied().unwrap_or_default(),
                        WhyReferrer::File(FileId::from_usize_unchecked(index)),
                    ));
                }
            }
        }
    }
    let resolved = resolve_lazy_members(
        files,
        MemberResolver {
            name_hash_keys,
            lazy_metadata: &lazy_metadata,
            lazy: &lazy,
            rename: &rename,
            has_wrap: !wrap_rename.is_empty(),
            shadows: &shadows,
        },
    );
    let parsed_scheduled: Vec<AtomicBool> =
        (0..files.len()).map(|_| AtomicBool::new(false)).collect();
    let archive_bytes = files.iter().fold(0usize, |total, file| {
        total.saturating_add(match file.extraction_view() {
            ExtractionView::Summary {
                lazy: true, data, ..
            } => data.len(),
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => {
                0
            }
        })
    });
    let chronology = pre.is_some() && bald_resolve_load_order::may_need(files);
    let link = Link {
        causal_only: why.is_none(),
        chronology,
        storage,
        files,
        undefined,
        forced,
        rename: &rename,
        file_seeds: &file_seeds,
        codegen: &codegen,
        shadows: &shadows,
        resolved: &resolved,
        scan: &scan,
        pre,
        parsed_scheduled: &parsed_scheduled,
        archive_bytes,
        on_parsed,
    };
    let mut private_why = Vec::new();
    let mut why = why.or_else(|| chronology.then_some(&mut private_why));
    let recorded = why.as_ref().map_or(0, |records| records.len());
    let topology = bald_pool_topology::TopologySnapshot::current();
    let compact = EXTRACTION.restart_on_conflict(
        topology
            .logical_cpus()
            .max(bald_pool_topology::inherited_cpus().map_or(0, <[usize]>::len)),
        topology.logical_per_core(),
        topology.performance_cores(),
    ) && !bald_pool_topology::linux_hybrid_host();
    // Conditional providers make speculative definitions provisional; settle them once in order.
    let conditional = ld_lld
        && file_seeds
            .iter()
            .any(|seed| seed.as_needed && !seed.codegen_shadows.is_empty());
    let ordered_gnu = || {
        Chosen::in_scan_order_seeded(
            name_hash_keys,
            files,
            &lazy,
            undefined,
            &rename,
            &file_seeds,
        )
    };
    let direct_gnu = !ld_lld
        && (!forced.is_empty()
            || lazy.is_partitioned()
                && EXTRACTION.ordered_gnu(
                    live.iter().filter(|&&is_live| !is_live).count(),
                    files.len(),
                ));
    let mut chosen = if direct_gnu {
        ordered_gnu()
    } else {
        initial_choice(
            ld_lld,
            compact
                || lazy.is_partitioned()
                || !forced.is_empty()
                || conditional
                || ld_lld && why.is_some(),
        )
    };
    // Nonmonotone or backward LLD loads replay in read order; monotone
    // forward closures already have that order, including constructors.
    chosen.restart_on_conflict |= chosen.lld_watch;
    let selected = extract(&link, &lazy, live, &mut chosen, why.as_deref_mut())?;
    // LLD resolves depth first as it reads inputs. Replay where competing
    // members or later regular definitions can change breadth-first ownership.
    let ambiguous = chronology
        && !chosen.in_order()
        && !chosen.lld_order
        && pre.is_some_and(|pre| {
            bald_resolve_load_order::ambiguous(
                storage,
                files,
                &selected.live,
                pre,
                if link.causal_only {
                    why.as_deref().map_or(&[], Vec::as_slice)
                } else {
                    &[]
                },
                ld_lld,
            )
        });
    if ld_lld && (chosen.lld_conflict() || ambiguous) {
        lazy.reset_states();
        if let Some(records) = why.as_deref_mut() {
            records.truncate(recorded);
        }
        let mut chosen = Chosen::default();
        chosen.lld_order = true;
        return extract(&link, &lazy, eager_inputs(files), &mut chosen, why);
    }
    if ld_lld
        || chosen.in_order()
        || (!chosen.contested() && !ambiguous && selected.order.is_sorted())
    {
        return Ok(selected);
    }
    // Replay GNU definition conflicts or nonmonotone member loads in scan order.
    lazy.reset_states();
    if let Some(records) = why.as_deref_mut() {
        records.truncate(recorded);
    }
    let mut chosen = ordered_gnu();
    extract(&link, &lazy, eager_inputs(files), &mut chosen, why)
}
/// Every input but the archive members, which start out not live.
/// What extraction reads besides the table.
struct Link<'a, 'link, 'table, T, R> {
    causal_only: bool,
    chronology: bool,
    storage: &'link bald_input_storage::LinkStorage,
    files: &'a [T],
    undefined: &'a [bald_script_name::Name],
    forced: &'a [bald_script_name::Name],
    rename: &'a R,
    file_seeds: &'a [FileSeed<'link, 'table>],
    codegen: &'a CodegenSeeds<'link, 'table>,
    shadows: &'a DsoShadows,
    resolved: &'a ResolvedMembers<'a, 'link, 'table>,
    scan: &'a Option<DemandScan>,
    pre: Option<&'a PreParsed<'link>>,
    parsed_scheduled: &'a [AtomicBool],
    archive_bytes: usize,
    on_parsed: Option<&'a (dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
}
/// Select the live members from the eager inputs' references, choosing
/// providers as `chosen` says.
fn extract<'link, 'table, T, R>(
    link: &Link<'_, 'link, 'table, T, R>,
    lazy: &'table LazyTable,
    live: Vec<bool>,
    chosen: &mut Chosen<'link>,
    mut why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Selection>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let &Link {
        causal_only,
        chronology,
        storage,
        files,
        undefined,
        forced,
        rename,
        file_seeds,
        codegen,
        shadows,
        resolved,
        scan,
        pre,
        parsed_scheduled,
        archive_bytes,
        on_parsed,
    } = link;
    let name_hash_keys = storage.name_hash().keys();
    // Draining in scan order follows every reference's referrer.
    chosen.lld_omit_member_causes = why.is_none();
    chosen.causal_only = causal_only;
    let want_why = why.is_some() || chosen.in_order() || chosen.lld_order;
    if chronology && chosen.lld_order {
        chosen.arrivals = Some(Box::new(bald_resolve_load_order::Arrival::new(
            live.clone(),
        )));
    }
    let mut worklist = Worklist {
        lazy,
        read_definitions: Vec::new(),
        queue: Vec::new(),
        causes: Vec::new(),
        live,
        order: Vec::new(),
    };
    seed_command_line(
        storage,
        name_hash_keys,
        (undefined, forced),
        want_why,
        &mut worklist,
    );
    let command_line_seeds = worklist.queue.len();
    chosen.map_walk.strong_roots(&worklist.queue);
    let mut scan = (*scan).clone();
    for (file, seed) in file_seeds.iter().enumerate() {
        for &entry in &seed.strong_shadows {
            chosen.note_strong_definer(entry, file);
        }
        if chosen.lld_watch {
            (chosen.lld_shadowed).extend(seed.shadows.iter().map(|entry| entry.key()));
        }
    }
    for (key, input, regular) in shadows.grouped(lazy.order()) {
        chosen.note_group_shadow(key, input, regular);
    }
    apply_definitions(file_seeds);
    let mut held = hold_as_needed_libraries((shadows, lazy), file_seeds);
    let mut conditional = if !chosen.lld_order && shadows.has_conditional() {
        bald_resolve_extract_worklist::conditional::References::new(
            files, file_seeds, shadows, lazy,
        )
    } else {
        None
    };
    if chosen.lld_order {
        worklist.read_definitions = read_definitions(lazy, file_seeds);
    }
    if file_seeds
        .iter()
        .any(|seed| !seed.deferred_commons.is_empty())
    {
        if !chosen.in_order() && !chosen.lld_order {
            chosen.contest();
        }
        for (file, seed) in file_seeds.iter().enumerate() {
            worklist.read_definitions.extend(
                seed.deferred_commons
                    .iter()
                    .map(|common| common.read_at(file)),
            );
        }
        worklist
            .read_definitions
            .sort_unstable_by_key(|&(input, _, _)| input);
    }
    let deferred_commons: Vec<_> = (file_seeds.iter())
        .flat_map(|file| file.deferred_commons.iter().copied())
        .collect();
    queue_file_seeds(
        file_seeds,
        shadows,
        lazy,
        want_why,
        &held,
        &mut worklist.queue,
        &mut worklist.causes,
    );
    if !chosen.lld_order {
        drop_defined_command_line_seeds(
            (file_seeds, shadows),
            &mut worklist,
            command_line_seeds,
            want_why,
        );
    }
    // The references read before these commons extract their own pick.
    if !chosen.in_order() {
        for common in &deferred_commons {
            common.apply();
        }
    }
    let mut codegen_pending = !codegen.queue.is_empty();
    loop {
        drain_with_pipeline(
            storage,
            files,
            resolved,
            rename,
            want_why,
            Pipeline {
                pre,
                parsed_scheduled,
                archive_bytes,
                on_parsed,
                why: why.as_deref_mut(),
                chosen: &mut *chosen,
            },
            &mut worklist,
        )?;
        let released = if chosen.needs_restart() {
            false
        } else {
            worklist.queue.clear();
            worklist.causes.clear();
            let needed = release_needed_libraries(
                name_hash_keys,
                files,
                shadows,
                want_why,
                &mut held,
                &mut scan,
                &mut worklist,
            );
            conditional.as_mut().is_some_and(|references| {
                references.release(name_hash_keys, files, want_why, &mut worklist)
            }) || needed
        };
        if !chosen.needs_restart() && !released && codegen_pending {
            codegen_pending = false;
            worklist.queue.clear();
            worklist.causes.clear();
            for (index, &entry) in codegen.queue.iter().enumerate() {
                if keeps_seed(lazy, &entry) {
                    worklist.queue.push(entry);
                    if want_why {
                        worklist.causes.push(
                            codegen
                                .causes
                                .get(index)
                                .copied()
                                .unwrap_or((&[], WhyReferrer::CommandLine)),
                        );
                    }
                }
            }
            continue;
        }
        if chosen.needs_restart() || !released {
            chosen.reorder_weaks(lazy.order(), &mut worklist.order);
            let arrivals = chosen
                .arrivals
                .take()
                .map(|arrival| arrival.finish())
                .or_else(|| {
                    if chronology {
                        chosen.visits.as_ref().map(|visits| {
                            bald_resolve_load_order::gnu_order(
                                &worklist.live,
                                visits,
                                &worklist.order,
                            )
                        })
                    } else {
                        None
                    }
                });
            return Ok(Selection {
                live: worklist.live,
                order: worklist.order,
                load_at: std::mem::take(&mut chosen.load_at),
                arrivals,
            });
        }
    }
}
/// Queue the held references of each library a member extracted since now
/// needs. Returns whether there is more to drain.
fn release_needed_libraries<'link, 'table, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    shadows: &DsoShadows,
    want_why: bool,
    held: &mut Vec<HeldReferences<'_, 'link, 'table>>,
    scan: &mut Option<DemandScan>,
    worklist: &mut Worklist<'link, 'table>,
) -> bool {
    // A library whose references the drain has since settled extracts
    // nothing either way.
    let lazy = worklist.lazy;
    let order = lazy.order();
    held.retain(|library| {
        library
            .seed
            .queue
            .iter()
            .any(|entry| keeps_seed(lazy, entry) && !shadows.hides(entry, library.library, order))
    });
    if held.is_empty() {
        return false;
    }
    let libraries: Vec<usize> = held.iter().map(|library| library.library).collect();
    let demanded =
        as_needed_libraries_demanded(name_hash_keys, files, &libraries, &worklist.live, scan);
    let mut demanded = demanded.into_iter();
    worklist.queue.clear();
    worklist.causes.clear();
    held.retain(|library| {
        if demanded.next() != Some(true) {
            return true;
        }
        let referrer = WhyReferrer::File(FileId::from_usize_unchecked(library.library));
        for (index, entry) in library.seed.queue.iter().enumerate() {
            if keeps_seed(lazy, entry)
                && !shadows.hides(entry, library.library, worklist.lazy.order())
            {
                worklist.queue.push(*entry);
                if want_why {
                    worklist.causes.push((
                        library.seed.names.get(index).copied().unwrap_or_default(),
                        referrer,
                    ));
                }
            }
        }
        false
    });
    !worklist.queue.is_empty()
}
fn collect_lazy_metadata<'link, T: ExtractionInput<'link>>(
    files: &[T],
    pre: Option<&PreParsed<'link>>,
) -> Vec<(&'link [GsymMeta], usize)> {
    // Counting each member's definitions walks every lazy symbol: Godot's
    // archives hold thousands of members, so count them in parallel.
    files
        .par_iter()
        .enumerate()
        .map(|(index, file)| {
            let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = file.extraction_view()
            else {
                return (&[][..], 0);
            };
            debug_assert_eq!(syms.len(), meta.len());
            let definition_count = syms
                .iter()
                .filter(|&&symbol| {
                    matches!(
                        symbol,
                        LazySym::Def(_) | LazySym::Common(_) | LazySym::StrongDef(_)
                    )
                })
                .count();
            if let Some(parsed) = pre {
                parsed.remember_globals(index, meta);
            }
            (meta, definition_count)
        })
        .collect()
}

fn drain_with_pipeline<'link, 'table, T, R>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    resolved: &ResolvedMembers<'_, 'link, 'table>,
    rename: &R,
    want_why: bool,
    pipeline: Pipeline<'_, 'link>,
    worklist: &mut Worklist<'link, 'table>,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let Pipeline {
        pre,
        parsed_scheduled,
        archive_bytes,
        on_parsed,
        why,
        chosen,
    } = pipeline;
    match pre {
        Some(parsed) => rayon::scope(|scope| {
            let spawned = Cell::new(false);
            let schedule = |member: usize, name: &'link str, data: &'link [u8]| {
                // Large archive sets have idle parse workers from the
                // first extraction. Schedule each member only once across
                // drains/replay, even if its slot was prefilled by a caller.
                if EXTRACTION.spawn_parsed_member(archive_bytes, data.len())
                    && parsed_scheduled[member]
                        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    spawned.set(true);
                    scope.spawn(move |_| {
                        if let Some(object) = parsed.fill(
                            storage,
                            member,
                            name,
                            data,
                            (files[member].archive_name_len(), files[member].rank()),
                        ) && let Some(analyze) = on_parsed
                        {
                            analyze(member, object);
                        }
                    });
                }
            };
            // Depth-first extraction can reach other roots late. Start their
            // independent parses now, without changing liveness or definition
            // states; errors are consumed only for the final selected members.
            if chosen.lld_order && worklist.lazy.is_partitioned() {
                for entry in &worklist.queue {
                    let Some(member) = entry.member.map(|member| member.index()) else {
                        continue;
                    };
                    if let ExtractionView::Summary {
                        name,
                        data,
                        lazy: true,
                        ..
                    } = files[member].extraction_view()
                    {
                        schedule(member, name, data);
                    }
                }
            }
            drain(
                files,
                resolved,
                rename,
                want_why,
                (why, chosen),
                worklist,
                &spawned,
                schedule,
            )
        }),
        None => drain(
            files,
            resolved,
            rename,
            want_why,
            (why, chosen),
            worklist,
            &Cell::new(false),
            |_, _, _| {},
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the drain keeps its tables, reporting and pool choice explicit"
)]
fn drain<'link, 'table, T, R, S>(
    files: &[T],
    resolved: &ResolvedMembers<'_, 'link, 'table>,
    rename: &R,
    want_why: bool,
    (mut why, chosen): (Option<&mut Vec<WhyExtract<'link>>>, &mut Chosen<'link>),
    worklist: &mut Worklist<'link, 'table>,
    own_pool: &Cell<bool>,
    mut spawn: S,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    S: FnMut(usize, &'link str, &'link [u8]),
{
    let members = |index: usize| match files[index].extraction_view() {
        ExtractionView::Summary {
            syms,
            meta,
            lazy: true,
            ..
        } => Some((syms, meta, resolved.member(index))),
        ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => None,
    };
    bald_resolve_extract_drain::drain(
        &members,
        rename,
        want_why,
        DrainState {
            lazy: worklist.lazy,
            queue: &mut worklist.queue,
            causes: &mut worklist.causes,
            live: &mut worklist.live,
            chosen,
            own_pool,
            read_definitions: &worklist.read_definitions,
        },
        |member, cause| {
            worklist.order.push(member);
            if let Some(records) = why.as_deref_mut()
                && let Some((symbol, referrer)) = cause
            {
                records.push(WhyExtract {
                    member: FileId::from_usize_unchecked(member),
                    referrer,
                    symbol,
                });
            }
            if let ExtractionView::Summary {
                name,
                data,
                lazy: true,
                ..
            } = files[member].extraction_view()
            {
                spawn(member, name, data);
            }
        },
    )
}
