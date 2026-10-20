//! Edits that may stop selecting an already linked archive member.

use crate::Changed;
use bald_macho_incr_state::StateView;
use bald_macho_input::MachoObject;
use rustc_hash::FxHashSet;

/// Body patching cannot remove an unneeded archive member and its loading
/// effects. Replan whenever an old archive demand disappears, or
/// a linked member drops a definition that might have selected it. Keeping a
/// reference to some other definition is not proof: archive cycles can keep
/// one another referenced after their last loose-object root disappears.
pub fn check(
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
    let archive_demand = |object: usize, global: usize| {
        let definer = state.global_at(global).definer as usize;
        definer < state.object_count() && definer != object && member(definer)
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
