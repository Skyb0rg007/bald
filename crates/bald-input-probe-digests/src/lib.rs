//! Invocation-local archive digests, tied to opened generations and raw views.
#![forbid(unsafe_code)]
use bald_input_name::NoteTime;
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Generation([u64; 7]);
impl Generation {
    /// Only Linux regular files on fine clocks can certify this handoff.
    pub fn opened(metadata: &Metadata) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt as _;
            let changed = bald_input_name::change_time_ns(metadata);
            if metadata.is_file()
                && !bald_input_name::changed_recently(metadata)
                && bald_input_name::timestamp_tick(std::time::Duration::from_nanos(changed)).is_zero()
            {
                return Some(Self([
                    metadata.dev(),
                    metadata.ino(),
                    metadata.len(),
                    metadata.mtime() as u64,
                    metadata.mtime_nsec() as u64,
                    metadata.ctime() as u64,
                    metadata.ctime_nsec() as u64,
                ]));
            }
        }
        let _ = metadata;
        None
    }
    /// The identity as words, to keep beyond this invocation (see
    /// `bald_input_shared_digests`).
    pub fn words(self) -> [u64; 7] {
        self.0
    }
    /// [`Self::words`] read back.
    pub fn from_words(words: [u64; 7]) -> Self {
        Self(words)
    }
    fn current(self, path: &Path) -> bool {
        std::fs::metadata(path).ok().and_then(|m| Self::opened(&m)) == Some(self)
    }
}

#[derive(Clone, Copy)]
struct Bound {
    generation: Generation,
    time: NoteTime,
    hash: u64,
}
#[derive(Default)]
struct State {
    probes: HashMap<Generation, u64>,
    views: HashMap<(usize, usize), Bound>,
}
#[derive(Default)]
pub struct Digests {
    present: AtomicBool,
    state: Mutex<State>,
}
impl Digests {
    /// Call after hashing the complete raw archive. The generation comes from
    /// the mapped file's handle, never a preliminary pathname observation.
    pub fn record(&self, path: &Path, generation: Option<Generation>, hash: u64) {
        if let Some(generation) = generation.filter(|g| hash != 0 && g.current(path)) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .probes
                .entry(generation)
                .and_modify(|old| {
                    if *old != hash {
                        *old = 0;
                    }
                })
                .or_insert(hash);
            self.present.store(true, Ordering::Relaxed);
        }
    }
    /// Bind the full loader's exact raw view only after its opened generation
    /// agrees before and after reading. Transcoded and racy reads stay outside.
    pub fn bind(&self, file: &File, before: &Metadata, data: &[u8], time: NoteTime) {
        if !self.present.load(Ordering::Relaxed) || data.len() as u64 != before.len() {
            return;
        }
        let Some(generation) = Generation::opened(before) else {
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(hash) = state.probes.get(&generation).copied().filter(|h| *h != 0) else {
            return;
        };
        if file.metadata().ok().and_then(|m| Generation::opened(&m)) == Some(generation) {
            state.views.insert((data.as_ptr() as usize, data.len()), Bound { generation, time, hash });
        }
    }
    /// A final full identity check is required even for private loader reads.
    /// Missing paths, new inodes and mtime-restored writes decline the hint.
    pub fn get(&self, path: &Path, data: &[u8], time: NoteTime) -> Option<u64> {
        if !self.present.load(Ordering::Relaxed) {
            return None;
        }
        let bound = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let bound = *state.views.get(&(data.as_ptr() as usize, data.len()))?;
            if state.probes.get(&bound.generation) != Some(&bound.hash) {
                return None;
            }
            bound
        };
        (bound.time == time && bound.generation.current(path)).then_some(bound.hash)
    }
}
