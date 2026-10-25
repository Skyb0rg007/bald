//! Input-report order survives parallel loading and cached relinks.
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Disabled reporting allocates nothing and never acquires a lock.
pub struct Ledger(Option<Box<Mutex<State>>>);

#[derive(Default)]
struct State {
    paths: Vec<PathBuf>,
    next_batch: usize,
    groups: FxHashMap<(usize, usize), usize>,
    positions: FxHashMap<PathBuf, (usize, usize, usize)>,
}

impl Ledger {
    pub fn new(enabled: bool) -> Self {
        Self(enabled.then(|| Box::new(Mutex::default())))
    }

    fn state(&self) -> Option<MutexGuard<'_, State>> {
        self.0.as_ref().map(|state| {
            state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        })
    }

    pub fn record(&self, path: &Path) {
        if let Some(mut state) = self.state() {
            state.paths.push(path.to_path_buf());
        }
    }

    pub fn begin_batch(&self) -> usize {
        self.state().map_or(0, |mut state| {
            let batch = state.next_batch;
            state.next_batch += 1;
            batch
        })
    }

    /// Each top-level input expands serially, including its nested scripts.
    /// Order groups by input position, then paths by their group's sequence.
    pub fn note(&self, path: &Path, group: (usize, usize)) {
        if let Some(mut state) = self.state() {
            let sequence = state.groups.entry(group).or_default();
            let position = (group.0, group.1, *sequence);
            *sequence += 1;
            state
                .positions
                .entry(path.to_path_buf())
                .and_modify(|old| *old = (*old).min(position))
                .or_insert(position);
        }
    }

    pub fn restore(&self, data: &[u8], at: usize) {
        let Some(mut state) = self.state() else {
            return;
        };
        let Some(notes) = crate::DecodedCacheNotes::decode(data, at) else {
            return;
        };
        let paths = notes.into_notes().map(|note| PathBuf::from(note.path));
        if state.positions.is_empty() {
            // A null link or patch already has a completely ordered ledger.
            // Put it before discovery probes; avoid per-path locks, position
            // hashes and sorting on this fast path.
            let mut restored: Vec<_> = paths.collect();
            restored.append(&mut state.paths);
            state.paths = restored;
        } else {
            let batch = state.next_batch;
            state.next_batch += 1;
            for (sequence, path) in paths.enumerate() {
                state
                    .positions
                    .entry(path.clone())
                    .or_insert((batch, 0, sequence));
                state.paths.push(path);
            }
        }
    }

    pub fn forget(&self, paths: &[PathBuf]) {
        if let Some(mut state) = self.state() {
            state.paths.retain(|path| !paths.contains(path));
        }
    }

    pub fn snapshot(&self) -> Vec<PathBuf> {
        let Some(state) = self.state() else {
            return Vec::new();
        };
        let mut seen = FxHashSet::default();
        let unique = state.paths.iter().filter(|path| seen.insert(*path));
        // Other formats retain their serial open order. Restoring an ELF
        // ledger gives paths the same positions as its original full link.
        if state.positions.is_empty() {
            return unique.cloned().collect();
        }
        // No ordering is needed for fewer than two unique paths.
        let mut unique = unique;
        let Some(first) = unique.next() else {
            return Vec::new();
        };
        let Some(second) = unique.next() else {
            return vec![first.clone()];
        };
        // Resolve each unique path's rank once, before sorting. Comparisons
        // then read integer keys instead of hashing and normalizing both
        // paths repeatedly. Borrow until the final output order is known.
        let mut ranked: Vec<_> = [first, second]
            .into_iter()
            .chain(unique)
            .map(|path| {
                let position = state.positions.get(path).copied().unwrap_or((
                    usize::MAX,
                    usize::MAX,
                    usize::MAX,
                ));
                (position, path)
            })
            .collect();
        ranked.sort_unstable();
        ranked.into_iter().map(|(_, path)| path.clone()).collect()
    }
}
