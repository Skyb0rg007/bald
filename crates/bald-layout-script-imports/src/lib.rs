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
        let Definition::Dynamic { weak, source, .. } = resolution.globals[global.index()].def
        else {
            return None;
        };
        dynamic
            .link_storage(
                global,
                weak && (metadata.lld || source.dso().is_none()),
                &section,
            )
            .map(|(sec, off)| ObjSym::Output(sec, off))
    };
    if !metadata.lld {
        for (name, _) in &metadata.script_dso_definitions {
            symbols
                .entry(name.clone())
                .or_insert_with(|| storage(name).unwrap_or(ObjSym::DefinedOnly));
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
    let unconditional: FxHashSet<_> = sc
        .effective_assignments()
        .filter(|a| !a.provide)
        .map(|a| a.name.as_bytes())
        .collect();
    let mut events = Vec::new();
    for command in sc.commands() {
        match command {
            bald_script_sections::Command::Assign(a) => events.push((&a.expr, Some(a))),
            bald_script_sections::Command::Assert(e, _) => events.push((e, None)),
            bald_script_sections::Command::Output(o) => {
                events.extend(
                    o.addr
                        .iter()
                        .chain(&o.align)
                        .chain(&o.at)
                        .map(|e| (e, None)),
                );
                for c in &o.body {
                    match c {
                        bald_script_sections::SecCommand::Assign(a) => {
                            events.push((&a.expr, Some(a)))
                        }
                        bald_script_sections::SecCommand::Data(d) => events.push((&d.expr, None)),
                        bald_script_sections::SecCommand::Input(_)
                        | bald_script_sections::SecCommand::Fill(_) => {}
                    }
                }
            }
            bald_script_sections::Command::Discard(_) => {}
        }
    }
    let references: FxHashMap<_, _> = facts.into_iter().flatten().filter(|f| f.kind == bald_script_early::FactKind::Reference).filter_map(|f| f.assignment.map(|id| (id, f.value))).collect();
    let mut seen = FxHashSet::default();
    let mut reads = FxHashSet::default();
    let mut result = FxHashSet::default();
    for (expr, assignment) in events {
        if let Some(a) = assignment {
            if a.provide {
                let active = !seen.contains(a.name.as_bytes())
                    && resolution.lookup(a.name.as_bytes()).is_some_and(|g| {
                        matches!(g.def, Definition::LinkerDefined)
                            && (reads.contains(a.name.as_bytes())
                                || g.strong_ref.is_some_and(|r| {
                                    use bald_resolve_types::StrongReference;
                                    match r {
                                        StrongReference::Forced => true,
                                        StrongReference::Expression => false,
                                        StrongReference::File(_) => references.get(&a.id).copied().unwrap_or(true),
                                    }
                                }))
                    });
                if !active {
                    continue;
                }
                result.insert(a.id);
            }
            seen.insert(a.name.as_bytes());
        }
        let mut names = Vec::new();
        expr.value_refs(&mut names);
        reads.extend(names);
    }
    // If no later statement supplied a referenced name, GNU retries its
    // first PROVIDE in the next evaluation pass.
    for a in sc.effective_assignments().filter(|a| a.provide) {
        if !seen.contains(a.name.as_bytes())
            && !unconditional.contains(a.name.as_bytes())
            && resolution.active_provide(a.name.as_bytes())
        {
            result.insert(a.id);
            seen.insert(a.name.as_bytes());
        }
    }
    result
}

/// Only evaluated GNU assignments can request loaded ELF headers.
pub fn reads_headers(
    sc: &Sections,
    resolution: &Resolution,
    outputs: &[bald_layout_merge_types::OutputSection],
    facts: Option<&Vec<bald_script_early::Defined>>,
) -> bool {
    if sc.lld {
        return sc.reads_headers_size();
    }
    if sc.default_precedes {
        return true;
    }
    if !sc.reads_headers_size() {
        return false;
    }
    let provided = provided(sc, resolution, facts);
    let live: FxHashSet<_> = outputs.iter().filter_map(|o| o.script_index()).collect();
    let assignment = |a: &bald_script_expr::Assign| {
        (!a.provide || provided.contains(&a.id)) && a.expr.reads_headers_size()
    };
    sc.phdrs().iter().any(|p| {
        p.at.iter()
            .chain(&p.flags)
            .any(bald_script_expr::Expr::reads_headers_size)
    }) || sc
        .regions()
        .iter()
        .any(|r| r.origin.reads_headers_size() || r.length.reads_headers_size())
        || sc.commands().iter().enumerate().any(|(index, c)| match c {
            bald_script_sections::Command::Assign(a) => assignment(a),
            bald_script_sections::Command::Assert(e, _) => e.reads_headers_size(),
            bald_script_sections::Command::Output(o) => {
                o.addr
                    .iter()
                    .chain(&o.align)
                    .chain(o.at.iter().filter(|_| live.contains(&index)))
                    .any(bald_script_expr::Expr::reads_headers_size)
                    || o.body.iter().any(|c| match c {
                        bald_script_sections::SecCommand::Assign(a) => assignment(a),
                        bald_script_sections::SecCommand::Data(d) => d.expr.reads_headers_size(),
                        bald_script_sections::SecCommand::Input(_)
                        | bald_script_sections::SecCommand::Fill(_) => false,
                    })
            }
            bald_script_sections::Command::Discard(_) => false,
        })
}
