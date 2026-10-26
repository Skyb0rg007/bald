use bald_script_expr::{Assign, AssignId};
use rustc_hash::{FxHashMap, FxHashSet};

/// Ordinary definitions retain document-order PROVIDE semantics. GNU OVERLAY
/// boundaries are fallbacks: user definitions win, otherwise the last generated
/// sanitized-name collision wins, even across appended scripts.
pub fn effective<'a, I>(assignments: I) -> impl Iterator<Item = &'a Assign>
where
    I: Iterator<Item = &'a Assign> + Clone,
{
    let mut seen = FxHashSet::default();
    let mut preceding = assignments.clone();
    let all = assignments.clone();
    let mut overlays: Option<FxHashMap<&'a [u8], Option<AssignId>>> = None;
    assignments.filter(move |assignment| {
        if !assignment.provide {
            return true;
        }
        if assignment.overlay_boundary {
            let selected = overlays.get_or_insert_with(|| {
                let mut selected = FxHashMap::default();
                for item in all.clone() {
                    let entry = selected
                        .entry(item.name.as_bytes())
                        .or_insert(Some(item.id));
                    if !item.overlay_boundary {
                        *entry = None;
                    } else if entry.is_some() {
                        *entry = Some(item.id);
                    }
                }
                selected
            });
            return selected.get(assignment.name.as_bytes()) == Some(&Some(assignment.id));
        }
        for prior in preceding.by_ref() {
            if prior.overlay_boundary {
                continue;
            }
            let first = seen.insert(prior.name.as_bytes());
            if prior.id == assignment.id {
                return first;
            }
        }
        unreachable!("assignment belongs to this script")
    })
}
