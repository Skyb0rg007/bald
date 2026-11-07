//! Conditional expression roots and positional GNU archive references.
pub mod definitions;
pub mod prefix;
use anyhow::Result;
use bald_input_types::LazySym;
use bald_resolve_extract_types::expressions::{Plan, Read};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_script_name::Name;
use rustc_hash::{FxHashMap, FxHashSet};

fn observations<'a, 'link, T: ExtractionInput<'link>>(
    files: &'a [T],
    live: Option<&[bool]>,
    wanted: &FxHashSet<&[u8]>,
) -> (FxHashMap<Vec<u8>, usize>, FxHashMap<Vec<u8>, usize>) {
    let (mut refs, mut defs) = (FxHashMap::default(), FxHashMap::default());
    for (index, file) in files.iter().enumerate() {
        if live.is_some_and(|live| !live[index]) {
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
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    let (name, reference) = match symbol {
                        LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => (*name, true),
                        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => (*name, false),
                    };
                    if wanted.contains(name) {
                        if reference {
                            refs.entry(name.to_vec()).or_insert(index + 1);
                        } else {
                            defs.entry(name.to_vec()).or_insert(index + 1);
                        }
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                for name in dso.defs.keys().filter(|name| wanted.contains(**name)) {
                    defs.entry(name.to_vec()).or_insert(index + 1);
                }
                for (name, _) in dso.strong_undefs.iter().filter(|(name, _)| wanted.contains(*name)) {
                    refs.entry(name.to_vec()).or_insert(index + 1);
                }
            }
        }
    }
    (refs, defs)
}

/// Do not perform a provisional selection unless a PROVIDE's RHS has reads
/// and some actual input or mandatory expression can demand its name.
/// Most links, including scripts with unreferenced defaults, stay one pass.
pub fn needs_expansion<'link, T: ExtractionInput<'link>>(files: &[T], undefined: &[Name], plan: &Plan) -> bool {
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
    !observations(files, None, &wanted).0.is_empty()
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
    let mut wanted: FxHashSet<_> = plan.provides.iter().map(|p| p.name.as_bytes()).collect();
    if !plan.lld {
        wanted.extend(plan.provides.iter().flat_map(|p| p.reads.iter().map(|r| r.name.as_bytes())));
    }
    loop {
        let live = select(&current)?;
        let (mut refs, mut defs) = observations(files, Some(&live), &wanted);
        for name in undefined {
            refs.insert(name.as_bytes().to_vec(), 0);
        }
        for read in &current.reads {
            refs.entry(read.name.as_bytes().to_vec())
                .and_modify(|p| *p = (*p).min(read.position))
                .or_insert(read.position);
        }
        let mut changed = false;
        for (index, provide) in plan.provides.iter().enumerate() {
            if provide.unconditional {
                active[index] = true;
            } else if !active[index]
                && refs.get(provide.name.as_bytes()).is_some_and(|&position| plan.lld || position <= provide.position)
                && !defs.contains_key(provide.name.as_bytes())
            {
                active[index] = true;
                for read in &provide.reads {
                    if !current.reads.contains(read) {
                        current.reads.push(read.clone());
                        changed = true;
                    }
                }
            }
            // Once GNU can define a demanded provider, later fallbacks create
            // no demand. Unresolved operands still allow the later RHS reads.
            if active[index]
                && !plan.lld
                && provide
                    .reads
                    .iter()
                    .all(|read| defs.get(read.name.as_bytes()).is_some_and(|&position| position <= provide.position))
            {
                defs.entry(provide.name.as_bytes().to_vec()).or_insert(provide.position);
            }
        }
        if !changed {
            return Ok(current);
        }
    }
}

/// Add expression references to the same per-input queue as ordinary
/// references, with GNU's command position and backward restriction.
pub fn seed<'link, 'table>(
    storage: &'link bald_input_storage::LinkStorage,
    keys: &bald_input_name::NameHashKeys,
    lazy: &'table bald_resolve_lazy_table::LazyTable,
    seeds: &mut [bald_resolve_extract_seeds::FileSeed<'link, 'table>],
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
