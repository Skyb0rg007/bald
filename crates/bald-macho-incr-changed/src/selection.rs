//! Edits that may stop selecting an already linked archive member.

use crate::Changed;
use bald_id::NonMaxU32;
use bald_macho_incr_state::StateView;
use bald_macho_input::MachoObject;
use rustc_hash::FxHashSet;

/// Preserve the ordinary patch path when no demand disappears. Otherwise,
/// try a rooted reachability proof before paying for a full replan.
pub fn check(
    state: &StateView<'_>,
    changed: &[Changed],
    parsed: &[MachoObject<'_>],
    removed: &[usize],
    inputs: crate::reachability::Inputs<'_, '_>,
    required: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    let result = unchanged(state, changed, parsed, removed);
    if result.is_err()
        // A new weak definition could make the old winning-copy proof stale.
        && !parsed.iter().any(|object| object.symbols.iter().any(|s| s.is_ext() && s.is_weak_def()))
        && possibly_retained(state, changed, parsed, removed, required)
        && crate::reachability::retained(state, inputs, required).is_some()
    {
        return Ok(());
    }
    result
}

fn unchanged(
    state: &StateView<'_>,
    changed: &[Changed],
    parsed: &[MachoObject<'_>],
    removed: &[usize],
) -> Result<(), String> {
    // Recorded archive objects use archive(member) names. A loose path with
    // that shape is conservatively replanned too; renames retain the shape.
    let member = |index: usize| {
        let name = state.object_name(index);
        name.ends_with(')') && name.contains('(')
    };
    // A removed member's code is freed like any removed object's, and the
    // check below covers what it demanded, so losing a demand on it is no
    // selection change.
    let archive_demand = |object: usize, global: usize| {
        // A linker-made definition has no definer to demand.
        state.global_at(global).definer.is_some_and(|definer| {
            let definer = definer.index();
            definer < state.object_count()
                && definer != object
                && member(definer)
                && !removed.contains(&definer)
        })
    };
    for (changed, object) in changed.iter().zip(parsed) {
        if changed.index >= state.object_count() {
            continue;
        }
        let mut demands: FxHashSet<_> = state
            .refs(changed.index)
            .filter(|&global| archive_demand(changed.index, global))
            .map(|global| state.global_at(global).name.as_bytes())
            .collect();
        let mut definitions: FxHashSet<_> = if member(changed.index) {
            state
                .defines(changed.index)
                .map(|global| state.global_at(global).name.as_bytes())
                .collect()
        } else {
            FxHashSet::default()
        };
        if demands.is_empty() && definitions.is_empty() {
            continue;
        }
        for symbol in &object.symbols {
            if symbol.is_stab() || !symbol.is_ext() {
                continue;
            }
            let name = object.sym_name(symbol);
            if symbol.is_undef() {
                // Weak Mach-O references still select archive definitions.
                demands.remove(name);
            } else {
                definitions.remove(name);
            }
        }
        if !demands.is_empty() {
            return Err("an archive demand disappeared; selection must be replanned".into());
        }
        if !definitions.is_empty() {
            return Err(
                "a linked archive member dropped a definition; selection must be replanned".into(),
            );
        }
    }
    if removed.iter().any(|&object| {
        state
            .refs(object)
            .any(|global| archive_demand(object, global))
    }) {
        return Err(
            "a removed object demanded an archive member; selection must be replanned".into(),
        );
    }
    Ok(())
}

/// Reject an unrooted old closure before reading any unchanged symbol tables.
/// Old winners overestimate reachability when definitions change; only the
/// subsequent unique-provider proof can accept a patch.
fn possibly_retained(
    state: &StateView<'_>,
    changed: &[Changed],
    parsed: &[MachoObject<'_>],
    removed: &[usize],
    required: &dyn Fn(&str) -> bool,
) -> bool {
    if !removed.is_empty() {
        return false;
    }
    let edits: rustc_hash::FxHashMap<_, _> = changed
        .iter()
        .zip(parsed)
        .map(|(changed, object)| (changed.index, object))
        .collect();
    let mut reached = vec![false; state.object_count()];
    let mut queue: Vec<_> = (0..state.object_count())
        .filter(|&index| {
            let name = state.object_name(index);
            !(name.ends_with(')') && name.contains('('))
        })
        .collect();
    queue.extend((0..state.global_count()).filter_map(|index| {
        let global = state.global_at(index);
        (global.definer.filter(|_| required(global.name))).map(NonMaxU32::index)
    }));
    while let Some(index) = queue.pop() {
        if index >= reached.len() || std::mem::replace(&mut reached[index], true) {
            continue;
        }
        let mut demand = |global| {
            if let Some(definer) = state.global_at(global).definer.map(NonMaxU32::index)
                && definer < reached.len()
                && !reached[definer]
            {
                queue.push(definer);
            }
        };
        if let Some(object) = edits.get(&index) {
            for symbol in object
                .symbols
                .iter()
                .filter(|s| !s.is_stab() && s.is_ext() && s.is_undef())
            {
                if let Some(global) = state.global_index_bytes(object.sym_name(symbol)) {
                    demand(global);
                }
            }
        } else {
            state.refs(index).for_each(demand);
        }
    }
    reached.into_iter().all(|reached| reached)
}
