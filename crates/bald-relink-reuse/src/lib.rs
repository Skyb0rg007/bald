//! Persistent, dependency-keyed relocation results for structural relinks.
//! Planning is refreshed; a hit skips the actual transformation of a chunk.
//! Only successful chunk transformations enter the sealed derived-result store.
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bald_relink_store::{LIMIT, Store};
type Entries = BTreeMap<[u8; 16], Arc<[u8]>>;
#[inline(always)]
fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}

#[derive(Default)]
pub struct Key(Vec<u8>);
impl Key {
    pub fn with_capacity(bytes: usize) -> Self {
        Self(Vec::with_capacity(bytes))
    }
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.word(bytes.len() as u64);
        self.0.extend_from_slice(&hash(bytes));
    }
    /// Inline a short field when it fits in the digest's space. Long fields
    /// keep the bounded 128-bit encoding; the length distinguishes both forms.
    pub fn compact_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() > 16 {
            self.bytes(bytes);
        } else {
            self.word(bytes.len() as u64);
            self.0.extend_from_slice(bytes);
        }
    }
    pub fn word(&mut self, word: u64) {
        self.0.extend_from_slice(&word.to_le_bytes());
    }
    pub fn optional(&mut self, value: Option<u64>) {
        self.word(u64::from(value.is_some()));
        if let Some(value) = value {
            self.word(value);
        }
    }
    pub fn finish(self) -> [u8; 16] {
        hash(&self.0)
    }
}

pub struct Session {
    path: PathBuf,
    engine: [u8; 16],
    previous: Store,
    next: Mutex<Entries>,
    owned: Mutex<BTreeMap<[u8; 16], Arc<Vec<u8>>>>,
    retained: AtomicUsize,
    lookups: AtomicUsize,
    hits: AtomicUsize,
    bytes: AtomicUsize,
    relocated: AtomicUsize,
    planning: Mutex<BTreeMap<&'static str, (usize, usize)>>,
    pub warm: bool,
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelocationReuse")
            .field("warm", &self.warm)
            .finish_non_exhaustive()
    }
}
impl Session {
    pub fn open(cache: bald_input_cache_state::CacheRead<'_>, kind: &str) -> Option<Arc<Self>> {
        if !cache.is_enabled() {
            return None;
        }
        // Reuse only while the shared cache's output generation remains valid.
        // A cold/incompatible cache or an externally edited image starts afresh.
        let compatible = cache
            .loaded()
            .zip(cache.output_path())
            .is_some_and(|(loaded, output)| {
                bald_input_cache_io::stat_path(output).is_some_and(|(md, now)| {
                    let old = loaded.output();
                    now == old.identity()
                        && bald_input_name::change_time_ns(&md) == old.ctime_ns()
                        && bald_input_cache_io::output_digest::matches(old, output, None)
                })
            });
        Self::open_store(cache, kind, compatible)
    }
    /// Derived results are sealed and keyed by all transformation inputs;
    /// this path is usable after output prepopulation has displaced the image.
    pub fn open_derived(
        cache: bald_input_cache_state::CacheRead<'_>,
        kind: &str,
    ) -> Option<Arc<Self>> {
        Self::open_store(cache, kind, cache.loaded().is_some())
    }
    /// For results whose keys prove every input independently of an output
    /// generation, including compiler links that deliberately veto null reuse.
    /// Callers must include their complete semantic input in every key.
    pub fn open_proven(
        cache: bald_input_cache_state::CacheRead<'_>,
        kind: &str,
    ) -> Option<Arc<Self>> {
        Self::open_store(cache, kind, true)
    }
    fn open_store(
        cache: bald_input_cache_state::CacheRead<'_>,
        kind: &str,
        compatible: bool,
    ) -> Option<Arc<Self>> {
        if !cache.replan_allowed() {
            return None;
        }
        let mut path = cache.cache_path()?.as_os_str().to_owned();
        path.push(format!(".{kind}-reuse"));
        let path = PathBuf::from(path);
        let executable = std::env::current_exe().ok()?;
        let metadata = std::fs::metadata(executable).ok()?;
        let identity = bald_input_name::metadata_identity(&metadata);
        let mut engine = Key::default();
        for word in [
            identity.size,
            identity.mtime_ns,
            identity.inode,
            identity.device,
            bald_input_name::change_time_ns(&metadata),
        ] {
            engine.word(word);
        }
        let engine = engine.finish();
        let previous = compatible
            .then(|| Store::open(&path, engine))
            .flatten()
            .unwrap_or_default();
        let warm = !previous.is_empty();
        Some(Arc::new(Self {
            path,
            engine,
            previous,
            next: Mutex::default(),
            owned: Mutex::default(),
            retained: AtomicUsize::new(0),
            lookups: AtomicUsize::new(0),
            hits: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            relocated: AtomicUsize::new(0),
            planning: Mutex::default(),
            warm,
        }))
    }
    /// Retain a generated metadata payload; a hit skips its encoder entirely.
    pub fn generate<E>(
        &self,
        phase: &'static str,
        key: [u8; 16],
        build: impl FnOnce() -> Result<Vec<u8>, E>,
    ) -> Result<Arc<[u8]>, E> {
        if let Some(bytes) = self.probe_plan(phase, key) {
            self.accept_plan(phase, key, bytes.clone());
            return Ok(bytes);
        }
        let bytes: Arc<[u8]> = Arc::from(build()?);
        self.keep(key, bytes.clone());
        Ok(bytes)
    }
    pub fn probe_plan(&self, phase: &'static str, key: [u8; 16]) -> Option<Arc<[u8]>> {
        self.planning
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(phase)
            .or_default()
            .1 += 1;
        self.probe(key)
    }
    pub fn accept_plan(&self, phase: &'static str, key: [u8; 16], bytes: Arc<[u8]>) {
        self.planning
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(phase)
            .or_default()
            .0 += 1;
        self.accept(key, bytes, false);
    }
    pub fn probe(&self, key: [u8; 16]) -> Option<Arc<[u8]>> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.retained(key)
    }
    /// Read a referenced record within an already-counted plan lookup.
    pub fn retained(&self, key: [u8; 16]) -> Option<Arc<[u8]>> {
        self.previous.load(&key)
    }
    pub fn accept(&self, key: [u8; 16], bytes: Arc<[u8]>, relocated: bool) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        if relocated {
            self.relocated.fetch_add(1, Ordering::Relaxed);
        }
        self.keep(key, bytes);
    }
    pub fn reuse(&self, key: [u8; 16], destination: &mut [u8], relocated: bool) -> bool {
        let Some(bytes) = self.probe(key).filter(|v| v.len() == destination.len()) else {
            return false;
        };
        destination.copy_from_slice(&bytes);
        self.accept(key, bytes, relocated);
        true
    }
    /// Replay a transformation and its disjoint side writes as one result.
    /// All lengths and ranges are checked before any destination is modified.
    pub fn reuse_ranges(
        &self,
        key: [u8; 16],
        output: &mut [u8],
        ranges: &[std::ops::Range<usize>],
    ) -> bool {
        let Some(len) = ranges.iter().try_fold(0usize, |len, r| {
            output.get(r.clone())?;
            len.checked_add(r.len())
        }) else {
            return false;
        };
        let Some(bytes) = self.probe(key).filter(|v| v.len() == len) else {
            return false;
        };
        let mut at = 0;
        for range in ranges {
            let end = at + range.len();
            output[range.clone()].copy_from_slice(&bytes[at..end]);
            at = end;
        }
        self.accept(key, bytes, true);
        true
    }
    pub fn record_ranges(&self, key: [u8; 16], output: &[u8], ranges: &[std::ops::Range<usize>]) {
        let Some(len) = ranges.iter().try_fold(0usize, |len, r| {
            output.get(r.clone())?;
            len.checked_add(r.len()).filter(|&n| n <= LIMIT - 104)
        }) else {
            return;
        };
        let mut bytes = Vec::with_capacity(len);
        for range in ranges {
            bytes.extend_from_slice(&output[range.clone()]);
        }
        self.record(key, &bytes);
    }
    fn keep(&self, key: [u8; 16], bytes: Arc<[u8]>) {
        if bytes.is_empty() {
            return;
        }
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        if next.contains_key(&key) {
            return;
        }
        let size = bytes.len().saturating_add(48);
        let total = self.retained.load(Ordering::Relaxed);
        if size > LIMIT.saturating_sub(total).saturating_sub(56) {
            return;
        }
        self.retained.store(total + size, Ordering::Relaxed);
        next.insert(key, bytes);
    }
    pub fn record(&self, key: [u8; 16], bytes: &[u8]) {
        if bytes.len() > LIMIT - 104 {
            return;
        }
        self.keep(key, Arc::from(bytes));
    }
    /// Retain an already-owned result without copying its payload again.
    pub fn record_shared(&self, key: [u8; 16], bytes: Arc<[u8]>) {
        if bytes.len() <= LIMIT - 104 {
            self.keep(key, bytes);
        }
    }
    /// Keep an encoder's allocation intact while sharing it with its consumer.
    pub fn record_owned(&self, key: [u8; 16], mut bytes: Vec<u8>) -> Arc<Vec<u8>> {
        if bytes.capacity() > bytes.len().saturating_mul(2).saturating_add(4096) {
            bytes.shrink_to_fit();
        }
        let bytes = Arc::new(bytes);
        let next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let mut owned = self.owned.lock().unwrap_or_else(|e| e.into_inner());
        let size = bytes.len().saturating_add(48);
        let total = self.retained.load(Ordering::Relaxed);
        if !bytes.is_empty()
            && !next.contains_key(&key)
            && !owned.contains_key(&key)
            && size <= LIMIT.saturating_sub(total).saturating_sub(56)
        {
            self.retained.store(total + size, Ordering::Relaxed);
            owned.insert(key, bytes.clone());
        }
        bytes
    }
    pub fn save(&self) {
        self.save_retaining_previous(true);
    }
    /// Publish only current results, retaining no unreferenced history.
    pub fn save_current(&self) {
        self.save_retaining_previous(false);
    }
    fn save_retaining_previous(&self, retain_previous: bool) {
        let shared = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let owned = self.owned.lock().unwrap_or_else(|e| e.into_inner());
        let next = owned
            .iter()
            .map(|(key, bytes)| (*key, bytes.as_slice()))
            .chain(shared.iter().map(|(key, bytes)| (*key, bytes.as_ref())))
            .collect();
        if let Some(size) = self
            .previous
            .publish(&self.path, self.engine, next, retain_previous)
        {
            self.retained.store(size, Ordering::Relaxed);
        }
    }
    pub fn report_phase(&self, phase: &str) {
        if self.warm {
            eprintln!(
                "bald: incremental {phase}: reused {} groups, rebuilt {} groups",
                self.hits.load(Ordering::Relaxed),
                self.lookups
                    .load(Ordering::Relaxed)
                    .saturating_sub(self.hits.load(Ordering::Relaxed))
            );
        }
    }
    pub fn account_plans(&self, phase: &'static str, hits: usize, rebuilt: usize) {
        let mut plans = self.planning.lock().unwrap_or_else(|e| e.into_inner());
        let entry = plans.entry(phase).or_default();
        entry.0 += hits;
        entry.1 += hits + rebuilt;
    }
    pub fn report_plans(&self) {
        if !self.warm {
            return;
        }
        for (phase, (hits, probes)) in self
            .planning
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            eprintln!(
                "bald: incremental {phase}: reused {hits} groups, rebuilt {} groups",
                probes.saturating_sub(*hits)
            );
        }
    }
    pub fn report(&self) {
        self.report_with(None);
    }
    /// Combine independent planning and image generations into one summary.
    pub fn report_with(&self, other: Option<&Self>) {
        if !self.warm && other.is_none_or(|s| !s.warm) {
            return;
        }
        self.report_plans();
        if let Some(other) = other {
            other.report_plans();
        }
        let sum = |field: fn(&Self) -> &AtomicUsize| {
            field(self).load(Ordering::Relaxed)
                + other.map_or(0, |s| field(s).load(Ordering::Relaxed))
        };
        let hits = sum(|s| &s.hits);
        eprintln!(
            "bald: incremental replan: reused {} chunks ({} bytes; {} relocated), rebuilt {} chunks; planning dependencies checked",
            hits,
            sum(|s| &s.bytes),
            sum(|s| &s.relocated),
            sum(|s| &s.lookups).saturating_sub(hits)
        );
    }
}

#[cfg(test)]
mod tests;
