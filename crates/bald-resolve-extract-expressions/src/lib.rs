//! Conditional expression roots and positional GNU archive references.
mod completion;
pub mod definitions;
pub mod globs;
pub mod prefix;
use anyhow::Result;
use bald_dynamic::DsoRefKind;
use bald_input_types::LazySym;
use bald_resolve_extract_types::expressions::{Plan, Provide, Read};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_script_name::Name;
use rustc_hash::{FxHashMap, FxHashSet};

fn observations<'a, 'link, T: ExtractionInput<'link>>(
    files: &'a [T],
    live: Option<&[bool]>,
    wanted: &FxHashSet<&[u8]>,
    lld: bool,
) -> (FxHashMap<Vec<u8>, usize>, FxHashMap<Vec<u8>, usize>) {
    let (mut refs, mut defs) = (FxHashMap::default(), FxHashMap::default());
    for (index, file) in files.iter().enumerate() {
        let selected = live.is_none_or(|live| live[index]);
        if !selected {
            continue;
        }
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    let name = object.sym_name(symbol);
                    if wanted.contains(name) {
                        if symbol.is_undef() {
                            refs.entry(name.to_vec()).or_insert(index + 1);
                        } else {
                            defs.entry(name.to_vec()).or_insert(index + 1);
                        }
                    }
                }
            }
            ExtractionView::Summary { syms, lazy, .. } => {
                for symbol in syms {
                    let (name, reference) = match symbol {
                        LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => (*name, true),
                        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => (*name, false),
                    };
                    if wanted.contains(name) {
                        // LLD's symbol table contains unextracted lazy names.
                        // Their definitions can activate PROVIDE; references
                        // hidden in dead archive members still cannot.
                        if lld && lazy && live.is_none() && !reference || reference {
                            refs.entry(name.to_vec()).or_insert(index + 1);
                        }
                        if !reference {
                            defs.entry(name.to_vec()).or_insert(index + 1);
                        }
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                for name in dso.defs.keys().filter(|name| wanted.contains(**name)) {
                    // Shared definitions are replaceable by LLD PROVIDEs.
                    if lld {
                        refs.entry(name.to_vec()).or_insert(index + 1);
                    } else {
                        defs.entry(name.to_vec()).or_insert(index + 1);
                    }
                }
                if lld {
                    // LLD observes the requested identity: hook@V must not
                    // activate an unrelated unversioned PROVIDE(hook=...).
                    for reference in &dso.refs {
                        if reference.kind != DsoRefKind::Needed && wanted.contains(reference.name) {
                            refs.entry(reference.name.to_vec()).or_insert(index + 1);
                        }
                    }
                } else {
                    for (name, _) in dso.strong_undefs.iter().filter(|(name, _)| wanted.contains(*name)) {
                        refs.entry(name.to_vec()).or_insert(index + 1);
                    }
                }
            }
        }
    }
    (refs, defs)
}

/// DEFINED may observe a conditional shared definition only when actual input
/// demand already retains the library. Guard mentions never create that demand.
pub fn retain_defined_libraries<'link, T: ExtractionInput<'link>>(
    files: &[T],
    plan: Option<&Plan>,
    live: &mut [bool],
    mut needed: impl FnMut(&[usize], &[bool]) -> Vec<bool>,
) {
    let Some(plan) = plan.filter(|plan| !plan.lld) else { return };
    let mut names = Vec::new();
    for guard in plan
        .reads
        .iter()
        .chain(plan.provides.iter().flat_map(|value| &value.reads))
        .filter_map(|read| read.guard.as_deref())
    {
        guard.symbol_refs(&mut names);
    }
    if names.is_empty() {
        return;
    }
    let libraries: Vec<_> = files
        .iter()
        .enumerate()
        .filter_map(|(index, file)| {
            let ExtractionView::Dso(dso) = file.extraction_view() else { return None };
            (dso.as_needed && names.iter().any(|name| dso.definition(name).is_some())).then_some(index)
        })
        .collect();
    for (library, kept) in libraries.iter().copied().zip(needed(&libraries, live)) {
        live[library] = kept;
    }
}

fn lld_catalog_mentions<'link, T: ExtractionInput<'link>>(
    files: &[T],
    wanted: &FxHashSet<&[u8]>,
) -> FxHashMap<Vec<u8>, usize> {
    let mut mentions = FxHashMap::default();
    for (index, file) in files.iter().enumerate() {
        match file.extraction_view() {
            ExtractionView::Summary { lazy: true, syms, .. } => {
                for symbol in syms {
                    if let LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) = symbol
                        && wanted.contains(name)
                    {
                        mentions.entry(name.to_vec()).or_insert(index + 1);
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                for name in dso.defs.keys().filter(|name| wanted.contains(**name)) {
                    mentions.entry(name.to_vec()).or_insert(index + 1);
                }
                for reference in &dso.refs {
                    if reference.kind != DsoRefKind::Needed && wanted.contains(reference.name) {
                        mentions.entry(reference.name.to_vec()).or_insert(index + 1);
                    }
                }
            }
            ExtractionView::Object(_) | ExtractionView::Summary { lazy: false, .. } => {}
        }
    }
    mentions
}

/// Do not perform a provisional selection unless a PROVIDE's RHS has reads
/// and some actual input or mandatory expression can demand its name.
/// Most links, including scripts with unreferenced defaults, stay one pass.
pub fn needs_expansion<'link, T: ExtractionInput<'link>>(files: &[T], undefined: &[Name], plan: &Plan) -> bool {
    if plan.reads.iter().chain(plan.provides.iter().flat_map(|p| &p.reads)).any(|read| read.guard.is_some()) {
        return true;
    }
    let wanted: FxHashSet<_> =
        plan.provides.iter().filter(|p| !p.unconditional && !p.reads.is_empty()).map(|p| p.name.as_bytes()).collect();
    if wanted.is_empty() {
        return false;
    }
    if undefined
        .iter()
        .map(Name::as_bytes)
        .chain(plan.reads.iter().map(|r| r.name.as_bytes()))
        .any(|n| wanted.contains(n))
    {
        return true;
    }
    !observations(files, None, &wanted, plan.lld).0.is_empty()
}

/// Reach a fixed point using only references in selected members. A read
/// inside an unselected archive member never activates a conditional RHS.
pub fn expand<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[Name],
    plan: &Plan,
    mut select: impl FnMut(&Plan) -> Result<Vec<bool>>,
) -> Result<Plan> {
    let mut current = Plan {
        lld: plan.lld,
        late_names: plan.late_names.clone(),
        reads: plan.reads.clone(),
        externs: plan.externs.clone(),
        openings: plan.openings.clone(),
        provides: Vec::new(),
    };
    let mut active = vec![false; plan.provides.len()];
    let mut catalog_mentions = None;
    let mut wanted: FxHashSet<_> = plan.provides.iter().map(|p| p.name.as_bytes()).collect();
    if !plan.lld {
        wanted.extend(plan.provides.iter().flat_map(|p| p.reads.iter().map(|r| r.name.as_bytes())));
    }
    let guards: Vec<_> = plan
        .reads
        .iter()
        .chain(plan.provides.iter().flat_map(|p| &p.reads))
        .filter_map(|read| read.guard.as_deref())
        .collect();
    if !guards.is_empty() {
        for guard in guards {
            let mut names = Vec::new();
            guard.symbol_refs(&mut names);
            wanted.extend(names);
        }
        let mut eager = bald_resolve_extract_types::eager_inputs(files);
        if !plan.lld {
            for (index, file) in files.iter().enumerate() {
                if matches!(file.extraction_view(), ExtractionView::Dso(dso) if dso.as_needed) {
                    eager[index] = false;
                }
            }
        }
        let (_, defs) = observations(files, Some(&eager), &wanted, plan.lld);
        current.reads.retain(|read| read_enabled(read, &defs));
    }
    // `active` only grows, so a pass that ends where it began has settled:
    // reads a guard drops early in a pass and the provider loop restores
    // are no change (comparing within the pass oscillated forever).
    for _ in 0..=plan.reads.len() + plan.provides.len() * 2 + 2 {
        let start = current.reads.clone();
        let active_before = active.iter().filter(|&&on| on).count();
        let mut query;
        let reading = if current.reads.iter().any(|read| read.guard.is_some()) {
            query = current.clone();
            for read in &mut query.reads {
                read.guard = None;
            }
            &query
        } else {
            &current
        };
        let live = select(reading)?;
        let (mut refs, mut defs) = observations(files, Some(&live), &wanted, plan.lld);
        for name in undefined {
            refs.insert(name.as_bytes().to_vec(), 0);
        }
        // Rebuild GNU activation demand in lexical order. Reads introduced by
        // a later PROVIDE must not reopen an earlier one on the next pass.
        let activation_reads = if plan.lld { &current.reads } else { &plan.reads };
        for read in activation_reads.iter().filter(|read| read_enabled(read, &defs)) {
            refs.entry(read.name.as_bytes().to_vec())
                .and_modify(|p| *p = (*p).min(read.position))
                .or_insert(read.position);
        }
        // Actual reads keep the ordinary selected-only pass. Only an LLD
        // provider with no selected mention needs the lazy symbol catalog;
        // cache it across the fixed point rather than rescanning dead members.
        if plan.lld
            && plan.provides.iter().enumerate().any(|(index, provide)| {
                !active[index]
                    && !provide.reads.is_empty()
                    && !refs.contains_key(provide.name.as_bytes())
                    && !defs.contains_key(provide.name.as_bytes())
            })
        {
            for (name, &position) in catalog_mentions.get_or_insert_with(|| lld_catalog_mentions(files, &wanted)).iter()
            {
                refs.entry(name.clone()).or_insert(position);
            }
        }
        current.reads.retain(|read| read_enabled(read, &defs));
        for read in &plan.reads {
            if read_enabled(read, &defs) && !current.reads.contains(read) {
                current.reads.push(read.clone());
            }
        }
        for step in 0..plan.provides.len() {
            let index = if plan.lld { plan.provides.len() - 1 - step } else { step };
            let provide = &plan.provides[index];
            if provide.unconditional
                || !active[index]
                    && refs
                        .get(provide.name.as_bytes())
                        .is_some_and(|&position| plan.lld || position <= provide.position)
                    && defs
                        .get(provide.name.as_bytes())
                        .is_none_or(|&position| !plan.lld && position > provide.position)
            {
                active[index] = true;
            }
            if active[index] && !provide.unconditional {
                for read in &provide.reads {
                    if read_enabled(read, &defs) {
                        // GNU opens later PROVIDEs after this expression introduced its operands.
                        if !plan.lld {
                            refs.entry(read.name.as_bytes().to_vec()).or_insert(read.position);
                        }
                        if !current.reads.contains(read) {
                            current.reads.push(read.clone());
                        }
                    }
                }
            }
            // Once GNU can define a demanded provider, later fallbacks create
            // no demand. Unresolved operands still allow the later RHS reads.
            if active[index]
                && !plan.lld
                && provide.reads.iter().all(|read| {
                    !read_enabled(read, &defs)
                        || defs.get(read.name.as_bytes()).is_some_and(|&position| position <= provide.position)
                })
            {
                defs.entry(provide.name.as_bytes().to_vec()).or_insert(provide.position);
            }
        }
        let settled = active.iter().filter(|&&on| on).count() == active_before
            && current.reads.len() == start.len()
            && current.reads.iter().all(|read| start.contains(read));
        if settled {
            for read in &mut current.reads {
                read.guard = None;
            }
            return Ok(current);
        }
    }
    anyhow::bail!("linker script expressions keep changing which symbols they read")
}

/// Install immediate GNU script assignments at their input boundary; later
/// assignments remain shadow observations until their command is reached.
pub fn seed_definitions<'link, 'table>(
    keys: &bald_input_name::NameHashKeys,
    lazy: &'table bald_resolve_lazy_table::LazyTable,
    seeds: &mut [bald_resolve_extract_seed_inputs::FileSeed<'link, 'table>],
    definitions: &[(Vec<u8>, usize, bool)],
    values: &[Provide],
    mut shadow: impl FnMut(usize, usize),
) -> bool {
    let deferred = deferred_assignments(values);
    let mut conditional = false;
    let mut commons = None;
    for (name, position, provide) in definitions {
        let Some(target) = lazy.entry_by_name(keys, name.as_slice()) else { continue };
        conditional |= *provide || *position != 0;
        if *provide || deferred.contains(&(name.as_slice(), *position)) {
            continue;
        }
        // A tentative input definition still upgrades from an archive before
        // the late assignment supplies its final value (GNU --defsym).
        let commons = commons.get_or_insert_with(|| {
            seeds
                .iter()
                .flat_map(|seed| &seed.queue)
                .filter(|entry| entry.upgrade_common)
                .map(|entry| entry.entry.key())
                .collect::<FxHashSet<_>>()
        });
        if commons.contains(&target.key()) {
            continue;
        }
        if *position <= target.as_match(lazy).member.index() {
            if let Some(seed) = seeds.get_mut(*position) {
                seed.definitions.push(bald_resolve_extract_seed_inputs::DefinitionSeed::new(
                    target.as_match(lazy),
                    bald_resolve_lazy_table::Definition::Real,
                ));
            }
        } else if *position < seeds.len() {
            shadow(target.key(), *position);
        }
    }
    conditional
}

/// Add expression references to the same per-input queue as ordinary
/// references, with GNU's command position and backward restriction.
pub fn seed<'link, 'table>(
    storage: &'link bald_input_storage::LinkStorage,
    keys: &bald_input_name::NameHashKeys,
    lazy: &'table bald_resolve_lazy_table::LazyTable,
    seeds: &mut [bald_resolve_extract_seed_inputs::FileSeed<'link, 'table>],
    reads: &[Read],
    want_why: bool,
) -> Vec<usize> {
    // Each reporting name is a distinct retained allocation. Its identity
    // follows the exact seed through queue filtering and extraction replay.
    let mut expression_names = Vec::new();
    for read in reads {
        let index = read.scan_position.min(seeds.len().saturating_sub(1));
        let Some(seed) = seeds.get_mut(index) else {
            continue;
        };
        let Some(target) = lazy.entry_by_name(keys, read.name.as_bytes()) else {
            continue;
        };
        let mut queued = bald_resolve_extract_queue::QueueEntry::reference_from(lazy, target, index);
        queued.blocked |= lazy.order().expression_backward(queued.target(), read.scan_position);
        queued.expression = !lazy.order().is_lld();
        queued.late_expression = lazy.order().is_lld();
        seed.queue.push(queued);
        if want_why {
            let name = storage.retain(read.name.clone().into_bytes());
            expression_names.push(name.as_ptr() as usize);
            seed.names.push(name);
        }
    }
    expression_names.sort_unstable();
    expression_names
}

/// Preserve the ordinary single-pass route when no conditional RHS can be read.
pub fn prepare<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[Name],
    plan: Option<&Plan>,
    select: impl FnMut(&Plan) -> Result<Vec<bool>>,
) -> Result<Option<Plan>> {
    match plan.filter(|plan| needs_expansion(files, undefined, plan)) {
        Some(plan) => expand(files, undefined, plan, select).map(Some),
        None => Ok(None),
    }
}

/// Preserve scan positions internally while displaying expression roots as internal references.
pub fn report_roots(
    names: &[usize],
    records: Option<&mut Vec<bald_resolve_extract_types::WhyExtract<'_>>>,
    start: usize,
    completion: Option<&[usize]>,
) {
    if let Some(records) = records {
        if let Some(frontiers) = completion {
            self::completion::reorder(&mut records[start..], frontiers);
        }
        if names.is_empty() {
            return;
        }
        for record in &mut records[start..] {
            if names.binary_search(&(record.symbol.as_ptr() as usize)).is_ok() {
                record.referrer = bald_resolve_extract_types::WhyReferrer::CommandLine;
            }
        }
    }
}

/// Additional explicit lookup names for LLD wrapping and script reads.
pub fn query_names(lld: bool, wrap: &[String], undefined: &[Name], expressions: Option<&Plan>) -> Vec<Name> {
    let mut wrap_queries = Vec::new();
    if lld && !wrap.is_empty() {
        wrap_queries.extend_from_slice(undefined);
        for name in wrap {
            wrap_queries.push(name.clone().into());
            wrap_queries.push(format!("__wrap_{name}").into());
        }
    }
    if let Some(plan) = expressions.filter(|plan| !plan.reads.is_empty() || !plan.externs.is_empty()) {
        if wrap_queries.is_empty() {
            wrap_queries.extend_from_slice(undefined);
        }
        wrap_queries.extend(plan.reads.iter().chain(&plan.externs).map(|read| read.name.clone()));
    }
    wrap_queries
}

/// Apply the existing lookup and archive-scan modes before collecting seeds.
pub fn configure_table(
    lazy: &mut bald_resolve_lazy_table::LazyTable,
    ld_lld: bool,
    skip_backward: bool,
    skip_backward_from_dsos: bool,
    keep_commons: bool,
) {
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
}

/// Preserve explicit LLD wrap roots ahead of deferred glob roots.
pub fn wrapped_roots<'link, T: ExtractionInput<'link>>(
    ld_lld: bool,
    files: &[T],
    initial: &[Name],
    wrap: &[String],
) -> Vec<Name> {
    if wrap.is_empty() {
        Vec::new()
    } else if ld_lld {
        bald_resolve_extract_wrap::option_roots(files, initial, wrap)
    } else {
        bald_resolve_extract_wrap::plugin_roots(files, initial, wrap)
    }
}

/// Assignments whose operands need the ordered script-opening readiness check.
pub(crate) fn deferred_assignments(
    values: &[bald_resolve_extract_types::expressions::Provide],
) -> FxHashSet<(&[u8], usize)> {
    values
        .iter()
        .filter(|value| value.unconditional && !value.reads.is_empty())
        .map(|value| (value.name.as_bytes(), value.position))
        .collect()
}

fn read_enabled(read: &Read, definitions: &FxHashMap<Vec<u8>, usize>) -> bool {
    read.guard
        .as_ref()
        .is_none_or(|guard| guard.predicate_value(&|name| definitions.get(name).is_some_and(|&at| at <= read.position)))
}
