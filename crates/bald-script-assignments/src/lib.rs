pub mod cli;
use bald_script_expr::{Assign, AssignId};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::{Arc, OnceLock};

pub mod commands;
pub mod parsed;

/// Ordinary definitions retain document-order PROVIDE semantics. GNU OVERLAY
/// boundaries are fallbacks: user definitions win, otherwise the last generated
/// sanitized-name collision wins, even across appended scripts.
pub fn effective<'a, I>(assignments: I) -> impl Iterator<Item = &'a Assign>
where
    I: Iterator<Item = &'a Assign> + Clone,
{
    effective_cached(assignments, None)
}

pub(crate) fn effective_cached<'a, I>(
    assignments: I,
    cache: Option<&'a OnceLock<Arc<FxHashSet<AssignId>>>>,
) -> impl Iterator<Item = &'a Assign>
where
    I: Iterator<Item = &'a Assign> + Clone,
{
    Effective {
        preceding: assignments.clone(),
        all: assignments.clone(),
        assignments,
        seen: FxHashSet::default(),
        overlays: None,
        cache,
    }
}

struct Effective<'a, I> {
    assignments: I,
    preceding: I,
    all: I,
    seen: FxHashSet<&'a [u8]>,
    overlays: Option<Arc<FxHashSet<AssignId>>>,
    cache: Option<&'a OnceLock<Arc<FxHashSet<AssignId>>>>,
}

impl<'a, I: Iterator<Item = &'a Assign> + Clone> Iterator for Effective<'a, I> {
    type Item = &'a Assign;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let assignment = self.assignments.next()?;
            if !assignment.provide || self.provided(assignment) {
                return Some(assignment);
            }
        }
    }
}

impl<'a, I: Iterator<Item = &'a Assign> + Clone> Effective<'a, I> {
    #[cold]
    fn provided(&mut self, assignment: &'a Assign) -> bool {
        if assignment.overlay_boundary {
            let selected = self.overlays.get_or_insert_with(|| {
                self.cache.map_or_else(
                    || Arc::new(selection(self.all.clone())),
                    |cache| Arc::clone(cache.get_or_init(|| Arc::new(selection(self.all.clone())))),
                )
            });
            return selected.contains(&assignment.id);
        }
        for prior in self.preceding.by_ref() {
            if prior.overlay_boundary {
                continue;
            }
            let first = self.seen.insert(prior.name.as_bytes());
            if prior.id == assignment.id {
                return first;
            }
        }
        unreachable!("assignment belongs to this script")
    }
}

fn selection<'a, I>(all: I) -> FxHashSet<AssignId>
where
    I: Iterator<Item = &'a Assign> + Clone,
{
    let mut selected = FxHashMap::default();
    let mut prefix: Option<&[u8]> = None;
    for item in all.clone().filter(|item| item.overlay_boundary) {
        let name = item.name.as_bytes();
        selected.insert(name, Some(item.id));
        prefix = Some(match prefix {
            None => name,
            Some(prior) => &prior[..prior.iter().zip(name).take_while(|(a, b)| a == b).count()],
        });
    }
    let prefix = prefix.unwrap_or_default();
    // Only generated names can collide. Ordinary assignments outside
    // their common prefix need no hashing or lookups at all.
    for item in all.clone().filter(|item| !item.overlay_boundary) {
        let name = item.name.as_bytes();
        if (prefix.is_empty() || name.first() == prefix.first() && name.starts_with(prefix))
            && let Some(entry) = selected.get_mut(name)
        {
            *entry = None;
        }
    }
    selected.into_values().flatten().collect()
}
