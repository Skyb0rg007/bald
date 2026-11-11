//! Native edits may change the IR optimizer's resolution or preservation roots.
use bald_macho_incr_changed::Changed;
use bald_macho_incr_state::{GlobalState, StateView};
use bald_macho_input::MachoObject;
use rustc_hash::{FxHashMap, FxHashSet};

pub fn check(
    state: &StateView<'_>,
    changed: &[Changed],
    objects: &[MachoObject<'_>],
    removed: &[usize],
) -> Result<(), String> {
    if !state.has_lto_definitions {
        return Ok(());
    }
    let ir = |index| state.global_at(index).flags & GlobalState::LTO != 0;
    for (&index, object) in changed
        .iter()
        .map(|change| &change.index)
        .zip(objects.iter().map(Some))
        .chain(removed.iter().map(|index| (index, None)))
    {
        let old_refs: FxHashSet<_> = if index < state.object_count() {
            state.refs(index).filter(|&global| ir(global)).collect()
        } else {
            FxHashSet::default()
        };
        let old_copies: FxHashMap<_, _> = if index < state.object_count() {
            state.weak_copies(index).filter(|&(global, _)| ir(global)).collect()
        } else {
            FxHashMap::default()
        };
        let old_defs: FxHashSet<_> = if index < state.object_count() {
            state
                .defines(index)
                .filter(|&global| ir(global) && state.global_at(global).flags & GlobalState::WEAK == 0)
                .collect()
        } else {
            FxHashSet::default()
        };
        let mut defs = FxHashSet::default();
        let mut refs = FxHashSet::default();
        let mut copies = FxHashMap::default();
        if let Some(object) = object {
            for symbol in &object.symbols {
                if symbol.is_stab() || !symbol.is_ext() {
                    continue;
                }
                let Some(global) = state.global_index_bytes(object.sym_name(symbol)).filter(|&i| ir(i)) else {
                    continue;
                };
                if symbol.is_undef() && !symbol.is_common() {
                    refs.insert(global);
                } else if symbol.is_defined_sect() && symbol.is_weak_def() {
                    copies.insert(global, bald_macho_incr_live::weak::hidden_copy(symbol));
                } else {
                    defs.insert(global);
                }
            }
        }
        // Strong overrides can invalidate callers folded or inlined by LTO.
        // An existing native winner's body may still change independently.
        if refs != old_refs || copies != old_copies || defs != old_defs {
            return Err("native references or weak copies change original IR preservation".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
