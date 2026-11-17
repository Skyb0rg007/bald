//! Script values of borrowed shared-library definitions, and which of a
//! script's PROVIDEs the link takes up.
//!
//! A script assignment that names a DSO definition (`x = dso_data;`) reads
//! the link-time storage the import received: its PLT entry or COPY slot.
//! Keeping that storage section-relative preserves both the value and its
//! output-section ownership while script addresses converge, instead of
//! guessing it from a numeric address. Only dynamic links whose script
//! names an import reach this module.

use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_state::ObjSym;
use bald_layout_types::DynInfo;
use bald_resolve_types::{Definition, Resolution};
use bald_script_sections::Sections;
use rustc_hash::{FxHashMap, FxHashSet};

/// Add script-readable storage for imports.
///
/// GNU ld lists every name a retained library defines
/// (`script_dso_definitions`); one without link-time storage stays defined
/// but valueless, as before. LLD resolves a script read only to a defined
/// symbol, which a COPY or canonical PLT makes of an import; other imports
/// remain unknown names.
pub fn add(
    script: Option<&Sections>,
    resolution: &Resolution<'_>,
    dynamic: &DynInfo,
    section: impl Fn(&[u8]) -> Option<OutputSectionId>,
    symbols: &mut FxHashMap<Vec<u8>, ObjSym>,
) {
    let metadata = &dynamic.metadata;
    let storage = |name: &[u8]| {
        let global = resolution.lookup_idx(name)?;
        let Definition::Dynamic { weak, source, .. } = resolution.globals[global.index()].def else {
            return None;
        };
        dynamic
            .link_storage(global, weak && (metadata.lld || source.dso().is_none()), &section)
            .map(|(sec, off)| ObjSym::Output(sec, off))
    };
    if !metadata.lld {
        for (name, _) in &metadata.script_dso_definitions {
            symbols.entry(name.clone()).or_insert_with(|| storage(name).unwrap_or(ObjSym::DefinedOnly));
        }
        return;
    }
    let Some(script) = script else {
        return;
    };
    for name in script.symbol_refs() {
        if !symbols.contains_key(name)
            && let Some(symbol) = storage(name)
        {
            symbols.insert(name.to_vec(), symbol);
        }
    }
}

/// The script's PROVIDE assignments whose symbol nothing else defined, so
/// the link defines it from the script.
pub fn provided(
    sc: &Sections,
    resolution: &Resolution,
    facts: Option<&Vec<bald_script_early::Defined>>,
) -> FxHashSet<bald_script_expr::AssignId> {
    if sc.lld || !sc.effective_assignments().any(|a| a.provide) {
        return sc
            .effective_assignments()
            .filter(|a| a.provide && resolution.active_provide(a.name.as_bytes()))
            .map(|a| a.id)
            .collect();
    }
    // With one candidate per name and no ordinary assignment to that name,
    // ordering cannot change the winner. Resolution already computed this
    // monotone demand closure; keep the common default-script path linear.
    let mut names = FxHashSet::default();
    let unique = sc.symbol_assignments().filter(|a| a.provide).all(|a| names.insert(a.name.as_bytes()));
    if unique && sc.symbol_assignments().filter(|a| !a.provide).all(|a| !names.contains(a.name.as_bytes())) {
        return sc
            .effective_assignments()
            .filter(|a| a.provide && resolution.active_provide(a.name.as_bytes()))
            .map(|a| a.id)
            .collect();
    }
    let mut events = Vec::new();
    let mut delayed = FxHashSet::default();
    for command in sc.commands() {
        match command {
            bald_script_sections::Command::Assign(a) => events.push((&a.expr, Some(a))),
            bald_script_sections::Command::Assert(e, _) => events.push((e, None)),
            bald_script_sections::Command::Output(o) => {
                for expr in o.addr.iter().chain(&o.align).chain(&o.subalign).chain(&o.at) {
                    delayed.insert(events.len());
                    events.push((expr, None));
                }
                for c in &o.body {
                    match c {
                        bald_script_sections::SecCommand::Assign(a) => events.push((&a.expr, Some(a))),
                        bald_script_sections::SecCommand::Data(d) => {
                            // Data expressions are evaluated after inputs open.
                            delayed.insert(events.len());
                            events.push((&d.expr, None));
                        }
                        bald_script_sections::SecCommand::Input(_) | bald_script_sections::SecCommand::Fill(_) => {}
                    }
                }
            }
            bald_script_sections::Command::Discard(_) => {}
        }
    }
    for declaration in sc.phdrs() {
        if let Some(expr) = &declaration.at {
            delayed.insert(events.len());
            events.push((expr, None));
        }
    }
    let references: FxHashMap<_, _> = facts
        .into_iter()
        .flatten()
        .filter(|f| f.kind == bald_script_early::FactKind::Reference)
        .filter_map(|f| f.assignment.map(|id| (id, (f.value, f.boundary != usize::MAX))))
        .collect();
    let mut seen = FxHashSet::default();
    let mut reads = FxHashSet::default();
    let mut result = FxHashSet::default();
    // Cache expression references once; retries only traverse the cold script
    // graph, never the input symbol tables.
    let events: Vec<_> = events
        .into_iter()
        .map(|(expr, assignment)| {
            let mut names = Vec::new();
            expr.value_refs(&mut names);
            (names, assignment)
        })
        .collect();
    // A priority queue is equivalent to ordered passes, but revisits only
    // providers whose demand changed. Reverse chains stay O(E log E), rather
    // than rescanning the entire script once per link in the chain.
    let mut waiting: FxHashMap<&[u8], Vec<usize>> = FxHashMap::default();
    let mut queue = std::collections::BinaryHeap::new();
    for (index, (_, assignment)) in events.iter().enumerate() {
        let Some(a) = assignment.filter(|a| a.provide) else {
            queue.push(std::cmp::Reverse((usize::from(delayed.contains(&index)), index)));
            continue;
        };
        if !resolution.active_provide(a.name.as_bytes()) {
            continue;
        }
        let Some(g) = resolution.lookup(a.name.as_bytes()).filter(|g| matches!(g.def, Definition::LinkerDefined))
        else {
            continue;
        };
        waiting.entry(a.name.as_bytes()).or_default().push(index);
        if matches!(g.strong_ref(), Some(bald_resolve_types::StrongReference::Forced)) {
            queue.push(std::cmp::Reverse((0, index)));
            continue;
        }
        if let Some(&(early, true)) = references.get(&a.id) {
            queue.push(std::cmp::Reverse((usize::from(!early), index)));
            continue;
        }
        if matches!(&resolution.active_script_provides,
            bald_resolve_types::ProvideActivation::Overrides(names)
                if names.get(a.name.as_bytes()) == Some(&true))
        {
            queue.push(std::cmp::Reverse((1, index)));
        }
        use bald_resolve_types::StrongReference;
        match g.strong_ref() {
            Some(StrongReference::Forced) => queue.push(std::cmp::Reverse((0, index))),
            Some(StrongReference::File(_)) => {
                let pass = usize::from(!references.get(&a.id).is_none_or(|r| r.0));
                queue.push(std::cmp::Reverse((pass, index)));
            }
            None => {
                if resolution.lookup_idx(a.name.as_bytes()).is_some_and(|id| {
                    matches!(resolution.original_script_defs.get(&id), Some(Definition::Dynamic { .. }))
                }) {
                    queue.push(std::cmp::Reverse((1, index)));
                }
            }
            Some(StrongReference::Expression) => {}
        }
    }
    let mut visited = vec![false; events.len()];
    while let Some(std::cmp::Reverse((pass, index))) = queue.pop() {
        let (names, assignment) = &events[index];
        // A first self-update reads the old value before publishing its write.
        // Wake earlier defaults before this event makes the name defined.
        if let Some(a) = assignment.filter(|a| !a.provide)
            && !seen.contains(a.name.as_bytes())
            && names.contains(&a.name.as_bytes())
            && let Some(providers) = waiting.remove(a.name.as_bytes())
        {
            let mut resume = false;
            for next in providers.into_iter().filter(|&next| next < index) {
                queue.push(std::cmp::Reverse((pass, next)));
                resume = true;
            }
            if resume {
                queue.push(std::cmp::Reverse((pass, index)));
                continue;
            }
        }
        if std::mem::replace(&mut visited[index], true) {
            continue;
        }
        if let Some(a) = assignment {
            if a.provide {
                if seen.contains(a.name.as_bytes()) {
                    continue;
                }
                result.insert(a.id);
            }
            seen.insert(a.name.as_bytes());
        }
        for &name in names {
            if reads.insert(name)
                && let Some(providers) = waiting.remove(name)
            {
                for next in providers {
                    queue.push(std::cmp::Reverse((pass + usize::from(next <= index), next)));
                }
            }
        }
    }
    result
}

/// LLD's static header policy. GNU tracks header reads as evaluation effects.
pub fn reads_headers(
    sc: &Sections,
    _resolution: &Resolution,
    _outputs: &[bald_layout_merge_types::OutputSection],
    _facts: Option<&Vec<bald_script_early::Defined>>,
) -> bool {
    sc.default_precedes || sc.lld && sc.reads_headers_size()
}
