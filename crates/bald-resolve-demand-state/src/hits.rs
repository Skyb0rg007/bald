//! Each input's demand matches, kept while the interest set they matched is unchanged.
use std::sync::{Arc, OnceLock};

/// One input's scan key (plugin mode, contents identity) and its matches.
type Slot<T> = ((bool, usize), Arc<Vec<T>>);

/// Per-input matches by input index. A restarted scan (backward archive
/// loads move inputs' chronological positions) merges these again instead
/// of rescanning every input's symbols. Replace it whenever the interest
/// names or renames change.
pub struct HitCache<T> {
    inputs: OnceLock<Vec<OnceLock<Slot<T>>>>,
}
impl<T> Default for HitCache<T> {
    fn default() -> Self {
        Self { inputs: OnceLock::new() }
    }
}
impl<T: Clone> HitCache<T> {
    /// `input`'s matches under `plugin` scanning, computing them on first use.
    /// `identity` names the scanned contents: a different file at the same
    /// index (after code generation) is scanned afresh.
    pub fn get_or_scan(
        &self,
        (inputs, input): (usize, usize),
        key: (bool, usize),
        scan: impl FnOnce() -> Vec<T>,
    ) -> Vec<T> {
        let Some(slot) = self.inputs.get_or_init(|| (0..inputs).map(|_| OnceLock::new()).collect()).get(input) else {
            return scan();
        };
        if let Some((scanned, hits)) = slot.get() {
            return if *scanned == key { hits.as_ref().clone() } else { scan() };
        }
        let hits = scan();
        let _ = slot.set((key, Arc::new(hits.clone())));
        hits
    }
}
