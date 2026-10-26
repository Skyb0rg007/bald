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
                let mut prefix: Option<&[u8]> = None;
                for item in all.clone().filter(|item| item.overlay_boundary) {
                    let name = item.name.as_bytes();
                    selected.insert(name, Some(item.id));
                    prefix = Some(match prefix {
                        None => name,
                        Some(prior) => {
                            &prior[..prior.iter().zip(name).take_while(|(a, b)| a == b).count()]
                        }
                    });
                }
                let prefix = prefix.unwrap_or_default();
                // Only generated names can collide. Ordinary assignments outside
                // their common prefix need no hashing or lookups at all.
                for item in all.clone().filter(|item| !item.overlay_boundary) {
                    let name = item.name.as_bytes();
                    if (prefix.is_empty()
                        || name.first() == prefix.first() && name.starts_with(prefix))
                        && let Some(entry) = selected.get_mut(name)
                    {
                        *entry = None;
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
