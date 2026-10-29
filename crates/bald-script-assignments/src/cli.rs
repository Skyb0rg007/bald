//! Names declared by command-line assignments, independent of script position.
use rustc_hash::FxHashSet;

#[derive(Clone, Debug, Default)]
pub struct Definitions(Option<Box<FxHashSet<Vec<u8>>>>);

impl Definitions {
    pub fn insert(&mut self, name: &[u8]) {
        self.0
            .get_or_insert_with(Default::default)
            .insert(name.to_vec());
    }

    /// Preserve declarations when independently parsed scripts are appended.
    pub fn append(&mut self, other: Self) {
        if let Some(names) = other.0 {
            self.0.get_or_insert_with(Default::default).extend(*names);
        }
    }

    /// LLD declares all CLI names before evaluating script expressions.
    #[inline]
    pub fn contains(&self, lld: bool, name: &[u8]) -> bool {
        lld && self.0.as_ref().is_some_and(|names| names.contains(name))
    }
}
