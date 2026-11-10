//! Library load commands observe declarations, including discarded code.
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;

/// Presence before and after replacing the changed objects. Consult this only
/// for dead-only imports; live reference counters answer the ordinary case.
pub(crate) fn library(state: &StateView<'_>, mini: &Mini, ordinal: i64) -> (bool, bool) {
    let (mut before, mut after) = (false, false);
    for object in 0..state.object_count() {
        let retained = !mini.old.contains(&object) && !mini.removed.contains(&object);
        for (index, _, _) in state.import_declarations(object) {
            if state.import_at(index).ordinal == ordinal {
                before = true;
                after |= retained;
            }
        }
        if before && after {
            break;
        }
    }
    // Provider assignments survive dead stripping even when import slots and
    // mini.weak_imports have been restricted to retained relocations.
    after |= mini.import_ordinal.values().any(|provider| provider.raw() == ordinal);
    (before, after)
}
