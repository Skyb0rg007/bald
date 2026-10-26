//! Provenance collected during an existing parser or renumbering walk.
use bald_script_expr::{Assign, AssignId};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::hash_map::Entry;

#[derive(Default)]
pub struct Parsed {
    generated: Option<FxHashMap<Box<[u8]>, Option<AssignId>>>,
    prior_user: bool,
}

impl Parsed {
    /// Ordinary scripts allocate nothing, including reserved user names.
    #[inline(always)]
    pub fn observe(&mut self, assignment: &Assign) {
        if assignment.overlay_boundary {
            self.generated(assignment);
        } else {
            self.user(assignment);
        }
    }

    #[inline(always)]
    pub fn user(&mut self, assignment: &Assign) {
        let name = assignment.name.as_bytes();
        if name.first() == Some(&b'_') && name.starts_with(b"__load_") {
            self.reserved_user(name);
        }
    }

    #[cold]
    fn reserved_user(&mut self, name: &[u8]) {
        if let Some(generated) = &mut self.generated {
            generated.insert(name.into(), None);
        } else {
            // An earlier user name may collide with a future generated name.
            // Leave that rare script to the general immutable-AST rebuild.
            self.prior_user = true;
        }
    }

    #[cold]
    pub fn generated(&mut self, assignment: &Assign) {
        let name = assignment.name.as_bytes();
        if !name.starts_with(b"__load_") {
            self.prior_user = true;
            self.generated = None;
        } else if !self.prior_user {
            match self.generated.get_or_insert_default().entry(name.into()) {
                Entry::Vacant(slot) => {
                    slot.insert(Some(assignment.id));
                }
                Entry::Occupied(mut slot) => {
                    if slot.get().is_some() {
                        slot.insert(Some(assignment.id));
                    }
                }
            }
        }
    }

    pub(crate) fn finish(self) -> Option<FxHashSet<AssignId>> {
        self.generated
            .map(|generated| generated.into_values().flatten().collect())
    }
}
