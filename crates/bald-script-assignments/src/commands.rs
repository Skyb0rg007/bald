//! Mutation-aware storage for the immutable script's generated-name selection.
use bald_script_expr::{Assign, AssignId};
use rustc_hash::FxHashSet;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug)]
pub struct Commands<T> {
    items: Vec<T>,
    selection: OnceLock<Arc<FxHashSet<AssignId>>>,
}

impl<T> Default for Commands<T> {
    fn default() -> Self {
        Vec::new().into()
    }
}

impl<T> From<Vec<T>> for Commands<T> {
    fn from(items: Vec<T>) -> Self {
        Self {
            items,
            selection: OnceLock::new(),
        }
    }
}

impl<T> Commands<T> {
    /// Seeded only from the complete parser/renumbering assignment walk.
    pub fn seed(&mut self, parsed: crate::parsed::Parsed) {
        self.selection.take();
        if let Some(selected) = parsed.finish() {
            let _ = self.selection.set(Arc::new(selected));
        }
    }

    pub fn into_vec(self) -> Vec<T> {
        self.items
    }

    /// Initialized only when iteration reaches a generated boundary. Clones
    /// share an initialized selection; mutable access invalidates only its copy.
    pub fn effective<'a, I>(&'a self, assignments: I) -> impl Iterator<Item = &'a Assign>
    where
        I: Iterator<Item = &'a Assign> + Clone,
    {
        crate::effective_cached(assignments, Some(&self.selection))
    }
}

impl<T> Deref for Commands<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Self::Target {
        &self.items
    }
}

impl<T> DerefMut for Commands<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.selection.take();
        &mut self.items
    }
}

impl<T> IntoIterator for Commands<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

impl<'a, T> IntoIterator for &'a Commands<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

impl<'a, T> IntoIterator for &'a mut Commands<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.selection.take();
        self.items.iter_mut()
    }
}
