use crate::{Roots, Selection};
use anyhow::Result;
use bald_error::implementation::integer_context as int_context;
use bald_input_materialize::PreParsed;
use bald_input_types::{FileId, LazySym, ObjectFile};
use bald_performance_policy::extraction::PRODUCTION as EXTRACTION;
use bald_resolve_extract_chosen::{Chosen, DrainOrder, forget_attempt};
use bald_resolve_extract_demand::DemandScan;
use bald_resolve_extract_drain::DrainState;
use bald_resolve_extract_expressions as expressions;
use bald_resolve_extract_members::metadata::{self, collect_lazy_metadata};
use bald_resolve_extract_members::{MemberResolver, ResolvedMembers, resolve_lazy_members};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_seed_inputs::FileSeed;
use bald_resolve_extract_seeds::{activation, collect_eager_seeds, shadows::dso_shadows};
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_extract_types::expressions::Provide;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyExtract, WhyReferrer, eager_inputs};
use bald_resolve_extract_worklist::{
    CodegenSeeds, Worklist, apply_definitions, drop_defined_command_line_seeds, held, hold_as_needed_libraries,
    initial_choice, keeps_seed, queue_file_seeds, read_definitions, seed_command_line,
};
use bald_resolve_lazy_table::{LazyTable, build_lazy_table_query_for_driver};
use bald_wrap_rename::build_wrap_rename;
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use std::{
    cell::Cell,
    sync::atomic::{AtomicBool, Ordering},
};
struct Pipeline<'a, 'link> {
    pre: Option<&'a PreParsed<'link>>,
    parsed_scheduled: &'a [AtomicBool],
    archive_bytes: usize,
    on_parsed: Option<&'a (dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&'a mut Vec<WhyExtract<'link>>>,
    chosen: &'a mut Chosen<'link>,
}
#[expect(clippy::too_many_arguments)]
pub(super) fn select_live_inputs<'link, T: ExtractionInput<'link>>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    roots: Roots<'_>,
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
    catalog: Option<&mut Option<bald_resolve_extract_demand::DemandCatalog>>,
    values: Option<&[Provide]>,
    globs: Option<(&[String], usize)>,
) -> Result<Selection> {
    let provisional = values.is_some();
    let values = values.unwrap_or_else(|| roots.expressions.map_or(&[], |plan| plan.provides.as_slice()));
    let expanded = expressions::prepare(files, roots.undefined, roots.expressions, |plan| {
        let mut reading = roots;
        reading.expressions = Some(plan);
        select_live_inputs(storage, files, reading, pre, None, None, None, Some(values), globs).map(|mut selection| {
            expressions::retain_defined_libraries(files, roots.expressions, &mut selection.live, |libraries, live| {
                bald_resolve_extract_demand::as_needed_libraries_demanded(
                    storage.name_hash().keys(),
                    files,
                    libraries,
                    live,
                    &mut None,
                )
            });
            selection.live
        })
    })?;
    let roots = Roots { expressions: expanded.as_ref().or(roots.expressions), ..roots };
    u32::try_from(files.len()).map_err(|e| int_context(e, "linker input count exceeds u32"))?;
    let name_hash_keys = storage.name_hash().keys();
    let mut live = eager_inputs(files);
    if live.iter().all(|is_live| *is_live) && roots.expressions.is_none_or(|p| p.externs.is_empty()) {
        if provisional && !roots.ld_lld {
            held::retain_libraries(name_hash_keys, files, values, &mut live, &mut None);
        }
        return Ok(Selection::eager(live));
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
        excluded_libraries,
        record_load_order,
    } = roots;
    let forced_roots =
        bald_resolve_extract_types::roots::early_undefined_roots(files, forced, wrap.is_empty() && lto.count == 0);
    let forced = forced_roots.as_deref().unwrap_or(forced);
    let wrap_rename = build_wrap_rename(storage, if ld_lld { &[] } else { wrap });
    let rename = |name: &[u8]| wrap_rename.get(name).copied();
    let wrap_queries = expressions::query_names(ld_lld, wrap, undefined, expressions);
    let query_undefined = if wrap_queries.is_empty() { undefined } else { &wrap_queries };
    let lazy_metadata = collect_lazy_metadata(files, pre);
    let filter_queries = ld_lld || (definitions.is_empty() && forced.is_empty() && lto.count == 0);
    let mut lazy = build_lazy_table_query_for_driver(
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
        ld_lld,
    );
    let initial = globs.map_or(undefined, |(_, start)| &undefined[..start]);
    let wrapped_roots = expressions::wrapped_roots(ld_lld, files, initial, wrap);
    let undefined = if wrapped_roots.is_empty() { initial } else { &wrapped_roots };
    expressions::configure_table(&mut lazy, ld_lld, skip_backward, skip_backward_from_dsos, keep_commons);
    // The final selection's table and rows stay with the link (`bald_resolve_name_keys`).
    let lazy = bald_resolve_name_keys::keep(storage, lazy, !provisional);
    let mut scan =
        DemandScan::for_candidates(name_hash_keys, files, &lazy, &wrap_rename, lto.library_rescan.is_some(), values);
    let common_names = bald_resolve_extract_shadows::common_names::potential(name_hash_keys, files, &lazy);
    let mut file_seeds = collect_eager_seeds(
        name_hash_keys,
        files,
        &lazy,
        &rename,
        !wrap_rename.is_empty(),
        why.is_some(),
        (scan.as_ref(), &common_names),
    );
    let (ordinary_reads, late_reads) = bald_resolve_extract_types::expressions::split_reads(expressions);
    let reads = bald_resolve_script_opening::Reads::new(files, &ordinary_reads, ld_lld);
    let expression_names = if expressions.is_some() {
        expressions::seed(storage, name_hash_keys, &lazy, &mut file_seeds, &reads.ordinary, why.is_some())
    } else {
        Vec::new()
    };
    if lto.count != 0 && !ld_lld {
        for seed in &mut file_seeds[lto.start..lto.start + lto.count] {
            bald_resolve_extract_types::demand::plugin_references(&mut seed.demand_hits);
        }
    }
    let original_ir = if let Some(ir) = lto.ir {
        bald_resolve_extract_seeds::original::reopen(
            name_hash_keys,
            &lazy,
            files,
            &mut file_seeds,
            &ir.reload_undefined,
        );
        bald_resolve_extract_seeds::original::preserve_with_replays(
            name_hash_keys,
            &lazy,
            &mut file_seeds,
            &ir.definitions,
            &ir.weak_undefined,
            &ir.shared_definitions,
            (files, &ir.replayed_shared),
        )
    } else {
        Default::default()
    };
    if lto.count != 0 {
        let seed = &mut file_seeds[lto.start];
        let original_names = if ld_lld || lto.ir.is_some() { lto.undefined } else { &[] };
        for name in original_names {
            let name = rename(name.as_bytes()).unwrap_or(name.as_bytes());
            if let Some(target) = lazy.entry_by_name(name_hash_keys, name)
                && original_ir.get(&target.key()).is_none_or(|bits| bits & 5 == 0)
                && (ld_lld || files[lazy.pick(target, lto.start).index()].read_until() == u32::MAX)
            {
                seed.queue.push(QueueEntry::reference_from(&lazy, target, lto.start));
                if why.is_some() {
                    seed.names.push(storage.retain(name.to_vec()).as_slice());
                }
            }
        }
    }
    let mut group_libraries =
        bald_resolve_group_libraries::Libraries::new(name_hash_keys, files, &file_seeds, &lazy, &live, &mut scan);
    if let Some(scan) = &mut scan {
        if let Some(boundary) = lto.library_rescan {
            scan.plugin_rescan(name_hash_keys, lto.start..lto.start + lto.count, lto.references, boundary);
        }
        let hits = file_seeds.iter_mut().map(|seed| std::mem::take(&mut seed.demand_hits));
        scan.absorb(hits, &live, !group_libraries.passes.is_empty());
    }
    held::rooted_ir_libraries((name_hash_keys, files, Some(&lazy)), roots, &[], &live, &mut scan);
    let active = activation::initial(&file_seeds);
    DemandScan::force_archive_roots(&mut scan, files, undefined, forced, (name_hash_keys, &lazy));
    let mut shadows = dso_shadows(
        name_hash_keys,
        &lazy,
        files,
        &file_seeds,
        (lto.start..lto.start + lto.count, lto.references),
        &rename,
    );
    if !shadows.plugin_inputs.is_empty() {
        held::defer_replaced_ir((name_hash_keys, files, &file_seeds, &live), (&mut shadows, &lazy, &mut scan));
    }
    if !undefined.is_empty() || expressions.is_some_and(|plan| !plan.externs.is_empty() || !plan.reads.is_empty()) {
        shadows.original_ir = original_ir;
    } else {
        drop(original_ir);
    }
    shadows.first_read_libraries.extend(
        group_libraries
            .passes
            .iter()
            .enumerate()
            .filter_map(|(i, p)| (*p == Some(0) && file_seeds[i].as_needed).then_some(i)),
    );
    let conditional_providers = !ld_lld
        && expressions::seed_definitions(
            name_hash_keys,
            &lazy,
            &mut file_seeds,
            definitions,
            values,
            |key, position| shadows.regular_definition(key, position),
        );
    let mut codegen = CodegenSeeds::default();
    if !ld_lld && lto.count != 0 {
        for (offset, seed) in file_seeds[lto.start..lto.start + lto.count].iter_mut().enumerate() {
            let index = lto.start + offset;
            let names = std::mem::take(&mut seed.names);
            let entries = std::mem::take(&mut seed.queue);
            for (slot, mut entry) in entries.into_iter().enumerate() {
                if entry.upgrade_common {
                    seed.queue.push(entry);
                    if why.is_some() {
                        seed.names.push(names[slot]);
                    }
                } else if !lto.library_rescan.map_or_else(
                    || shadows.hides(&entry, index, lazy.order(), false),
                    |_| shadows.hides_plugin_reference(&entry, lto.start + lto.count, lazy.order()),
                ) {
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
    let mut resolved = resolve_lazy_members(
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
    if !provisional && wrap_rename.is_empty() {
        resolved.publish(storage, lazy.name_key_bound(), &lazy_metadata);
    }
    let parsed_scheduled: Vec<AtomicBool> = (0..files.len()).map(|_| AtomicBool::new(false)).collect();
    let archive_bytes = files.iter().fold(0usize, |total, file| {
        total.saturating_add(match file.extraction_view() {
            ExtractionView::Summary { lazy: true, data, .. } => data.len(),
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => 0,
        })
    });
    let load_order = record_load_order || bald_resolve_load_order::needed(files, !ld_lld, lazy.order());
    let link = Link {
        globs: globs.map(|(patterns, _)| patterns),
        wrap: if ld_lld { wrap } else { &[] },
        load_order,
        demand_live: None,
        late_reads: &late_reads,
        storage,
        files,
        undefined,
        forced,
        excluded_libraries,
        rename: &rename,
        file_seeds: &file_seeds,
        script: bald_resolve_script_opening::Commands {
            definitions,
            values,
            externs: expressions.map_or(&[], |p| p.externs.as_slice()),
            reads: &reads.tracked,
            positions: expressions.map_or(&[], |p| p.openings.as_slice()),
        },
        codegen: &codegen,
        libcalls: lto.libcalls,
        shadows: &shadows,
        resolved: &resolved,
        scan: &scan,
        pre,
        parsed_scheduled: &parsed_scheduled,
        archive_bytes,
        on_parsed,
    };
    let mut why = why;
    let recorded = why.as_ref().map_or(0, |records| records.len());
    let compact = globs.is_some() || bald_resolve_extract_worklist::restart_on_conflict() || ld_lld && why.is_some();
    let conditional = ld_lld
        && file_seeds
            .iter()
            .any(|seed| !seed.ordered_dso.is_empty() || seed.as_needed && !seed.codegen_shadows.is_empty());
    let seeded_groups = std::cell::OnceCell::new();
    let library_groups = std::cell::RefCell::new((Vec::new(), std::cell::OnceCell::new()));
    let ordered_gnu = |libraries: &bald_resolve_group_libraries::Libraries| {
        let mut chosen = if libraries.passes.is_empty() {
            Chosen::in_scan_order_seeded(name_hash_keys, files, &lazy, undefined, &rename, &file_seeds, &seeded_groups)
        } else {
            let views = libraries.inputs(files);
            let mut seeded = library_groups.borrow_mut();
            if seeded.0 != libraries.passes {
                *seeded = (libraries.passes.clone(), std::cell::OnceCell::new());
            }
            Chosen::in_scan_order_seeded(name_hash_keys, &views, &lazy, undefined, &rename, &file_seeds, &seeded.1)
        };
        chosen.triggers = Some(Vec::new());
        chosen
    };
    let direct_gnu = !ld_lld
        && (!group_libraries.passes.is_empty()
            || load_order
            || !reads.tracked.is_empty()
            || !expressions.is_none_or(|p| p.externs.is_empty())
            || conditional_providers
            || !forced.is_empty()
            || lazy.is_partitioned()
                && EXTRACTION.ordered_gnu(live.iter().filter(|&&is_live| !is_live).count(), files.len()));
    let mut chosen = if direct_gnu {
        ordered_gnu(&group_libraries)
    } else {
        initial_choice(ld_lld, compact || lazy.is_partitioned() || !forced.is_empty() || conditional || load_order)
    };
    if ld_lld && (load_order || globs.is_some() || why.is_some()) {
        chosen.lld_frontiers = Some((0..files.len()).collect());
    }
    chosen.restart_on_conflict |= chosen.lld_watch();
    let mut selected = extract(&link, &lazy, live, &mut chosen, why.as_deref_mut())?;
    if ld_lld && chosen.lld_conflict() {
        forget_attempt(&lazy, why.as_deref_mut(), recorded);
        let mut chosen = Chosen::default();
        chosen.order = DrainOrder::LldDepthFirst;
        if load_order || globs.is_some() || why.is_some() {
            chosen.lld_frontiers = Some((0..files.len()).collect());
        }
        selected = extract(&link, &lazy, eager_inputs(files), &mut chosen, why.as_deref_mut())?;
    }
    if !ld_lld && !chosen.in_order() && (chosen.contested() || !selected.order.is_sorted()) {
        forget_attempt(&lazy, why.as_deref_mut(), recorded);
        chosen = ordered_gnu(&group_libraries);
        selected = extract(&link, &lazy, eager_inputs(files), &mut chosen, why.as_deref_mut())?;
    }
    if !ld_lld
        && held::requires_replay(
            name_hash_keys,
            files,
            &file_seeds,
            &selected.live,
            !selected.order.is_sorted(),
            &mut scan.clone(),
        )
    {
        let live = selected.live.clone();
        forget_attempt(&lazy, why.as_deref_mut(), recorded);
        chosen = ordered_gnu(&group_libraries);
        let replay = Link { demand_live: Some(&live), ..link };
        selected = extract(&replay, &lazy, eager_inputs(files), &mut chosen, why.as_deref_mut())?;
    }
    loop {
        let shown = group_libraries.passes.clone();
        if !group_libraries.update(name_hash_keys, files, &lazy, &selected.live, &chosen) {
            break;
        }
        let kept: Vec<_> =
            (0..shown.len()).filter(|&i| shown[i].is_none() && group_libraries.passes[i].is_some()).collect();
        if lto.count == 0
            && bald_resolve_group_libraries::selection_stands(
                (name_hash_keys, files, &file_seeds, &lazy),
                &kept,
                (&selected.live, &selected.order, chosen.triggers.as_deref()),
                |member| resolved.member(member),
            )
        {
            continue;
        }
        forget_attempt(&lazy, why.as_deref_mut(), recorded);
        chosen = ordered_gnu(&group_libraries);
        selected = extract(&link, &lazy, eager_inputs(files), &mut chosen, why.as_deref_mut())?;
    }
    let pending_activation = !ld_lld && activation::pending(&file_seeds, &active);
    let conditional = pending_activation && metadata::conditional_definitions(&selected.live, &shadows);
    let later_reference = pending_activation
        && metadata::later_conditional_reference(
            files,
            &file_seeds,
            (&selected.live, &selected.order),
            &resolved,
            &shadows,
        );
    let mut retention_scan = None;
    if conditional || later_reference || pending_activation && lto.count != 0 && lto.library_rescan.is_some() {
        let mut active = active;
        let mut activated = shadows.clone();
        // What the selection was last extracted with; only shadows added since can change it.
        let mut replayed = activated.clone();
        let mut activation_scan = scan.clone();
        if later_reference && !chosen.in_order() {
            forget_attempt(&lazy, why.as_deref_mut(), recorded);
            chosen = ordered_gnu(&group_libraries);
            selected = extract(&link, &lazy, eager_inputs(files), &mut chosen, why.as_deref_mut())?;
        }
        if !selected.load_at.is_empty() {
            activation::eager(name_hash_keys, files, &file_seeds, &selected.live, &mut activation_scan);
            activation_scan = activation_scan.as_ref().map(|scan| scan.after_loads(&selected.load_at));
        }
        while activation::update(
            name_hash_keys,
            files,
            &file_seeds,
            &selected.live,
            (&mut active, &mut activated, &mut activation_scan),
            (!group_libraries.passes.is_empty()).then_some(group_libraries.passes.as_slice()),
        ) {
            if !newly_shadowed(
                files,
                &selected.order,
                chosen.triggers.as_deref(),
                &resolved,
                &lazy,
                (&replayed, &activated),
            ) {
                continue;
            }
            replayed = activated.clone();
            forget_attempt(&lazy, why.as_deref_mut(), recorded);
            let mut rebound = resolve_lazy_members(
                files,
                MemberResolver {
                    name_hash_keys,
                    lazy_metadata: &lazy_metadata,
                    lazy: &lazy,
                    rename: &rename,
                    has_wrap: !wrap_rename.is_empty(),
                    shadows: &activated,
                },
            );
            if !provisional && wrap_rename.is_empty() {
                rebound.publish(storage, lazy.name_key_bound(), &lazy_metadata);
            }
            let live = selected.live.clone();
            let replay = Link {
                demand_live: Some(&live),
                shadows: &activated,
                resolved: &rebound,
                scan: &activation_scan,
                ..link
            };
            chosen = ordered_gnu(&group_libraries);
            selected = extract(&replay, &lazy, eager_inputs(files), &mut chosen, why.as_deref_mut())?;
            activation_scan = activation_scan.as_ref().map(|scan| scan.after_loads(&selected.load_at));
        }
        if catalog.is_some() {
            retention_scan = activation_scan;
        }
    }
    if !ld_lld {
        loop {
            let proofs = chosen.map_walk.script_libraries().to_vec();
            let events = chosen.map_walk.script_retention(&lazy);
            let Some(actual) =
                held::script_replay(name_hash_keys, files, &proofs, &events, &selected.live, &scan, &selected.load_at)
            else {
                break;
            };
            let live = selected.live.clone();
            forget_attempt(&lazy, why.as_deref_mut(), recorded);
            chosen = ordered_gnu(&group_libraries);
            let replay = Link { demand_live: Some(&live), scan: &actual, ..link };
            selected = extract(&replay, &lazy, eager_inputs(files), &mut chosen, why.as_deref_mut())?;
        }
    }
    if !expression_names.is_empty() || ld_lld && why.is_some() {
        expressions::report_roots(&expression_names, why, recorded, chosen.lld_frontiers.as_deref());
    }
    if provisional && !ld_lld {
        let mut actual = held::script_scan(&scan, &selected.live, &selected.load_at);
        held::retain_libraries(name_hash_keys, files, values, &mut selected.live, &mut actual);
    }
    if let Some(catalog) = catalog {
        *catalog = retention_scan.or(scan).map(DemandScan::into_catalog);
    }
    Ok(selected)
}
struct Link<'a, 'link, 'table, T, R> {
    globs: Option<&'a [String]>,
    load_order: bool,
    late_reads: &'a [bald_script_name::Name],
    wrap: &'a [String],
    demand_live: Option<&'a [bool]>,
    storage: &'link bald_input_storage::LinkStorage,
    files: &'a [T],
    undefined: &'a [bald_script_name::Name],
    forced: &'a [bald_script_name::Name],
    excluded_libraries: &'a [String],
    rename: &'a R,
    file_seeds: &'a [FileSeed<'link, 'table>],
    script: bald_resolve_script_opening::Commands<'a>,
    codegen: &'a CodegenSeeds<'link, 'table>,
    libcalls: &'a [bald_script_name::Name],
    shadows: &'a DsoShadows,
    resolved: &'a ResolvedMembers<'a, 'link, 'table>,
    scan: &'a Option<DemandScan>,
    pre: Option<&'a PreParsed<'link>>,
    parsed_scheduled: &'a [AtomicBool],
    archive_bytes: usize,
    on_parsed: Option<&'a (dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
}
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
        mut globs,
        load_order,
        demand_live,
        late_reads,
        wrap,
        storage,
        files,
        undefined,
        forced,
        excluded_libraries,
        rename,
        file_seeds,
        script,
        codegen,
        libcalls,
        shadows,
        resolved,
        scan,
        pre,
        parsed_scheduled,
        archive_bytes,
        on_parsed,
    } = link;
    let name_hash_keys = storage.name_hash().keys();
    chosen.lld_omit_member_causes = why.is_none();
    let want_why = why.is_some() || chosen.in_order() || chosen.lld_order();
    // The queue holds at most a reference per archive member symbol. Reserve
    // that up front: untouched capacity costs address space only, and growth
    // by copying sits on the serial drain.
    let bound: usize = (files.iter())
        .map(|file| match file.extraction_view() {
            ExtractionView::Summary { syms, lazy: true, .. } => syms.len(),
            ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => 0,
        })
        .sum();
    let mut worklist = Worklist {
        lazy,
        read_definitions: Vec::new(),
        queue: Vec::with_capacity(bound),
        causes: Vec::new(),
        live,
        order: Vec::new(),
    };
    seed_command_line(storage, name_hash_keys, (undefined, forced), want_why, &mut worklist);
    let command_line_seeds = worklist.queue.len();
    chosen.map_walk.strong_roots(name_hash_keys, lazy, &worklist.queue);
    let mut scan = (*scan).clone();
    let source = demand_live.unwrap_or(&worklist.live);
    held::command_ir_roots((name_hash_keys, files, file_seeds, source), (shadows, &scan), (lazy, &mut worklist.queue));
    let keep = held::at_read(name_hash_keys, files, source, &mut scan);
    chosen.map_walk.script_providers(name_hash_keys, files, lazy, rename, script, undefined.iter().chain(forced), keep);
    bald_resolve_extract_worklist::seed_definitions(chosen, file_seeds, shadows);
    chosen.shared_commons.configure(name_hash_keys, files, lazy, excluded_libraries);
    for (key, input, regular) in shadows.grouped(lazy.order()) {
        chosen.note_group_shadow(key, input, regular);
    }
    apply_definitions(file_seeds);
    let mut held = hold_as_needed_libraries((shadows, lazy), file_seeds);
    if let Some(live) = demand_live {
        held::defer_unneeded(name_hash_keys, files, live, &mut scan, &mut held);
    }
    let mut conditional = if !chosen.lld_order() && shadows.has_conditional() {
        bald_resolve_extract_worklist::conditional::References::new(files, file_seeds, shadows, lazy)
    } else {
        None
    };
    if chosen.lld_order() {
        worklist.read_definitions = read_definitions(lazy, file_seeds);
    }
    if file_seeds.iter().any(|seed| !seed.deferred_commons.is_empty()) {
        if !chosen.in_order() && !chosen.lld_order() {
            chosen.contest();
        }
        for (file, seed) in file_seeds.iter().enumerate() {
            worklist.read_definitions.extend(seed.deferred_commons.iter().map(|common| common.read_at(file)));
        }
        worklist.read_definitions.sort_unstable_by_key(bald_resolve_extract_queue::ReadDefinition::point);
    }
    let deferred_commons: Vec<_> = (file_seeds.iter()).flat_map(|file| file.deferred_commons.iter().copied()).collect();
    let Worklist { queue, causes, .. } = &mut worklist;
    queue_file_seeds(file_seeds, shadows, &chosen.shared_commons, lazy, want_why, &held, queue, causes);
    if !chosen.lld_order() {
        drop_defined_command_line_seeds((file_seeds, shadows), &mut worklist, command_line_seeds, want_why);
    }
    held::queue_script_seeds(
        storage,
        (name_hash_keys, files, file_seeds, shadows, &scan),
        (lazy, demand_live.unwrap_or(&worklist.live)),
        chosen,
        want_why,
        (&mut worklist.queue, &mut worklist.causes),
    );
    if !chosen.in_order() {
        for common in &deferred_commons {
            common.apply();
        }
    }
    if let Some(references) = conditional.as_mut().filter(|_| demand_live.is_some() && script.definitions.is_empty()) {
        references.release(name_hash_keys, files, want_why, &mut worklist, demand_live);
    }
    let mut codegen_pending = !codegen.queue.is_empty();
    let mut libcalls = libcalls.iter();
    let mut late_reads = Some(late_reads);
    let mut real_roots = bald_resolve_extract_wrap::RealRoots::default();
    let mut scripts = expressions::globs::Scripts::defer(globs.is_some(), &mut worklist.queue, &mut worklist.causes);
    loop {
        drain_with_pipeline(
            storage,
            files,
            resolved,
            rename,
            want_why,
            Pipeline { pre, parsed_scheduled, archive_bytes, on_parsed, why: why.as_deref_mut(), chosen: &mut *chosen },
            &mut worklist,
        )?;
        let released = if chosen.needs_restart() {
            false
        } else {
            worklist.queue.clear();
            worklist.causes.clear();
            let events = chosen.map_walk.script_retention(lazy);
            if let Some(scan) = &mut scan {
                scan.script_events(name_hash_keys, &events);
            }
            if let Some(references) = &mut conditional {
                references.script_events(name_hash_keys, &events);
            }
            let needed = held::release(
                (name_hash_keys, files, shadows),
                want_why,
                &mut held,
                &mut scan,
                &mut worklist,
                chosen,
                rename,
            );
            conditional.as_mut().is_some_and(|references| {
                references.release(name_hash_keys, files, want_why, &mut worklist, demand_live)
            }) || needed
        };
        if !chosen.needs_restart()
            && !released
            && expressions::globs::stage(
                storage,
                name_hash_keys,
                files,
                &mut globs,
                &mut scripts,
                (&worklist.live, &worklist.order, chosen.lld_frontiers.as_deref()),
                (lazy, &mut worklist.queue, &mut worklist.causes),
                wrap,
                want_why,
            )
        {
            continue;
        }
        if !chosen.needs_restart() && !released && codegen_pending {
            codegen_pending = false;
            worklist.queue.clear();
            worklist.causes.clear();
            for (index, &entry) in codegen.queue.iter().enumerate() {
                if keeps_seed(lazy, &entry) {
                    worklist.queue.push(entry);
                    if want_why {
                        worklist
                            .causes
                            .push(codegen.causes.get(index).copied().unwrap_or((&[], WhyReferrer::CommandLine)));
                    }
                }
            }
            continue;
        }
        if !chosen.needs_restart()
            && !released
            && bald_resolve_extract_worklist::libcalls::seed_next(
                storage,
                name_hash_keys,
                &mut libcalls,
                want_why,
                &mut worklist,
            )
        {
            continue;
        }
        if !chosen.needs_restart() && !released && !wrap.is_empty() {
            let mut roots = real_roots.wrappers(undefined, files, &worklist.live, wrap, |name| {
                lazy.entry_by_name(name_hash_keys, name).is_some()
            });
            roots.extend(real_roots.demand(files, &worklist.live, wrap));
            if let Some(late_reads) = late_reads.take() {
                roots.extend(bald_resolve_extract_wrap::unresolved_roots(files, &worklist.live, late_reads));
            }
            seed_command_line(storage, name_hash_keys, (&roots, &[]), want_why, &mut worklist);
            if !worklist.queue.is_empty() {
                continue;
            }
        }
        if chosen.needs_restart() || !released {
            chosen.reorder_weaks(lazy.order(), &mut worklist.order);
            let load_order = if load_order {
                Some(bald_resolve_load_order::ranks(
                    &worklist.live,
                    &worklist.order,
                    chosen.visits(),
                    chosen.lld_frontiers.as_deref(),
                )?)
            } else {
                None
            };
            return Ok(Selection {
                script_undefined: chosen.map_walk.finish_script(lazy),
                script_provided: chosen.map_walk.script_provided(),
                script_definitions: chosen.map_walk.script_definitions(),
                live: worklist.live,
                load_order,
                order: worklist.order,
                load_at: std::mem::take(&mut chosen.load_at),
            });
        }
    }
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
    let Pipeline { pre, parsed_scheduled, archive_bytes, on_parsed, why, chosen } = pipeline;
    match pre {
        Some(parsed) => rayon::scope(|scope| {
            let spawned = Cell::new(false);
            let schedule = |member: usize, name: &'link str, data: &'link [u8]| {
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
            if chosen.lld_order() && worklist.lazy.is_partitioned() {
                for entry in &worklist.queue {
                    let Some(member) = entry.member.map(|member| member.index()) else {
                        continue;
                    };
                    if let ExtractionView::Summary { name, data, lazy: true, .. } = files[member].extraction_view() {
                        schedule(member, name, data);
                    }
                }
            }
            drain(files, resolved, rename, want_why, (why, chosen), worklist, &spawned, schedule)
        }),
        None => drain(files, resolved, rename, want_why, (why, chosen), worklist, &Cell::new(false), |_, _, _| {}),
    }
}
#[expect(clippy::too_many_arguments, reason = "the drain keeps its tables, reporting and pool choice explicit")]
fn drain<'link, 'table, T, R, S>(
    files: &[T],
    resolved: &ResolvedMembers<'_, 'link, 'table>,
    rename: &R,
    want_why: bool,
    (mut why, chosen): (Option<&mut Vec<WhyExtract<'link>>>, &mut Chosen<'link>),
    worklist: &mut Worklist<'link, 'table>,
    own_pool: &Cell<bool>,
    spawn: S,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    S: FnMut(usize, &'link str, &'link [u8]),
{
    // Scheduling a parse is idempotent: early starts and extraction share it.
    let spawn = std::cell::RefCell::new(spawn);
    let schedule = |member: usize| {
        if let ExtractionView::Summary { name, data, lazy: true, .. } = files[member].extraction_view() {
            (spawn.borrow_mut())(member, name, data);
        }
    };
    let members = |index: usize| match files[index].extraction_view() {
        ExtractionView::Summary { syms, meta, lazy: true, .. } => Some((syms, meta, resolved.member(index))),
        ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => None,
    };
    let mut on_extract = |member: usize, cause: Option<bald_resolve_extract_queue::Cause<'link>>| {
        worklist.order.push(member);
        if let Some(records) = why.as_deref_mut()
            && let Some((symbol, referrer)) = cause
        {
            records.push(WhyExtract { member: FileId::from_usize_unchecked(member), referrer, symbol });
        }
        schedule(member);
    };
    // lld's member set without lld's order, when that can be proved.
    let summaries = |index: usize| match files[index].extraction_view() {
        ExtractionView::Summary { syms, lazy: true, .. } => Some(syms),
        ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => None,
    };
    if bald_resolve_extract_unordered::drain(
        worklist.lazy,
        chosen,
        (&members, &summaries),
        rename,
        want_why,
        (&worklist.queue, &worklist.causes),
        &mut worklist.live,
        (&worklist.read_definitions, Some(&mut |member| schedule(member))),
        &mut on_extract,
    )? {
        return Ok(());
    }
    let drained = bald_resolve_extract_drain::drain(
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
        on_extract,
    );
    // A verified plan must match what the ordered drain loaded.
    bald_resolve_extract_unordered::check_plan(&worklist.live);
    drained
}
/// Whether a selected member may lose its extraction to shadows added since
/// the selection was extracted. Activation only adds shadows, and a member
/// drawn in by a name that is not newly shadowed is drawn in again at the
/// same point; one with no recorded trigger counts any newly shadowed name.
fn newly_shadowed<'link, T: ExtractionInput<'link>>(
    files: &[T],
    selected: &[usize],
    triggers: Option<&[(usize, usize)]>,
    resolved: &ResolvedMembers<'_, 'link, '_>,
    lazy: &LazyTable,
    (before, after): (&DsoShadows, &DsoShadows),
) -> bool {
    let mut trigger = vec![usize::MAX; if triggers.is_some() { files.len() } else { 0 }];
    for &(member, key) in triggers.unwrap_or_default() {
        trigger[member] = key;
    }
    selected.par_iter().any(|&member| {
        let ExtractionView::Summary { syms, lazy: true, .. } = files[member].extraction_view() else {
            return false;
        };
        let mut hidden = syms.iter().zip(resolved.member(member)).filter_map(|(symbol, entry)| {
            let entry =
                entry.filter(|_| matches!(symbol, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_)))?;
            (after.shared_before_member(entry, member, lazy) && !before.shared_before_member(entry, member, lazy))
                .then_some(entry.key())
        });
        let key = trigger.get(member).copied().unwrap_or(usize::MAX);
        let drawn = key != usize::MAX && resolved.member(member).iter().flatten().any(|entry| entry.key() == key);
        if drawn { hidden.any(|hidden| hidden == key) } else { hidden.next().is_some() }
    })
}
