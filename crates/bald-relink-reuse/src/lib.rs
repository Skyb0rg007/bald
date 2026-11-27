//! Persistent, dependency-keyed relocation results for structural relinks.
//! Planning is refreshed; a hit skips the actual transformation of a chunk.
//! Only successful chunk transformations enter the sealed derived-result store.
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use bald_relink_store::{LIMIT, Store};
type Entries = BTreeMap<[u8; 16], Payload>;
pub type StateItem = (u128, Vec<u8>);

enum Payload {
    Shared(Arc<[u8]>),
    Owned(Arc<Vec<u8>>),
}

impl Payload {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Shared(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}
#[inline(always)]
fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}

fn report_line(arguments: std::fmt::Arguments<'_>) {
    let line = format!("{arguments}\n");
    eprint!("{line}");
}

/// All derived namespaces share the running binary's identity. Like the main
/// input cache, fix it for this process; leave failed observations retryable.
fn engine_identity() -> Option<[u8; 16]> {
    static ENGINE: OnceLock<[u8; 16]> = OnceLock::new();
    if let Some(engine) = ENGINE.get() {
        return Some(*engine);
    }
    let executable = std::env::current_exe().ok()?;
    let metadata = std::fs::metadata(executable).ok()?;
    let identity = bald_input_name::metadata_identity(&metadata);
    let mut engine = Key::default();
    for word in
        [identity.size, identity.mtime_ns, identity.inode, identity.device, bald_input_name::change_time_ns(&metadata)]
    {
        engine.word(word);
    }
    Some(*ENGINE.get_or_init(|| engine.finish()))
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
    /// Encode a long list of byte strings through fixed-size chunks hashed in
    /// parallel, without retaining a per-item encoding: lengths delimit items
    /// as in `bytes`, and the item count and chunk boundaries are part of the key.
    pub fn bytes_chunked<T: Sync>(&mut self, items: &[T], bytes: impl Fn(&T) -> &[u8] + Sync) {
        use rayon::prelude::*;
        let chunks: Vec<[u8; 16]> = (items.par_chunks(4096))
            .map(|chunk| {
                let mut key = Self::with_capacity(chunk.len() * 24);
                for item in chunk {
                    key.bytes(bytes(item));
                }
                key.finish()
            })
            .collect();
        self.word(items.len() as u64);
        self.bytes(chunks.as_flattened());
    }
    #[cfg(test)]
    /// Encode both fields exactly as two `bytes` calls. Aliased slices share
    /// their digest, including the length; distinct views keep separate hashes.
    fn byte_pair(&mut self, first: &[u8], second: &[u8]) {
        let start = self.0.len();
        self.bytes(first);
        if std::ptr::eq(first, second) {
            self.0.extend_from_within(start..);
        } else {
            self.bytes(second);
        }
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
    /// Encode a value through its derived `Hash`: the discriminant and every
    /// fixed-width field in order, without formatting it as text first.
    pub fn hashed<T: std::hash::Hash + ?Sized>(&mut self, value: &T) {
        value.hash(&mut KeyHasher(self));
    }
    pub fn optional(&mut self, value: Option<u64>) {
        self.word(u64::from(value.is_some()));
        if let Some(value) = value {
            self.word(value);
        }
    }
    #[cfg(test)]
    /// Finish one structured key and retain its buffer for the next key.
    fn finish_reset(&mut self) -> [u8; 16] {
        let digest = hash(&self.0);
        self.0.clear();
        digest
    }
    pub fn finish(self) -> [u8; 16] {
        hash(&self.0)
    }
}

/// Appends whatever a `Hash` implementation writes; `finish` is never read.
struct KeyHasher<'k>(&'k mut Key);
impl std::hash::Hasher for KeyHasher<'_> {
    fn write(&mut self, bytes: &[u8]) {
        self.0.0.extend_from_slice(bytes);
    }
    fn finish(&self) -> u64 {
        0
    }
}

pub struct Session {
    path: PathBuf,
    engine: [u8; 16],
    previous: Store,
    next: Mutex<Entries>,
    state_items: Mutex<Option<Vec<StateItem>>>,
    retained: AtomicUsize,
    lookups: AtomicUsize,
    hits: AtomicUsize,
    bytes: AtomicUsize,
    relocated: AtomicUsize,
    planning: Mutex<BTreeMap<PlanPhase, (usize, usize)>>,
    pub warm: bool,
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelocationReuse").field("warm", &self.warm).finish_non_exhaustive()
    }
}
impl Session {
    /// Derived results are sealed and keyed by all transformation inputs;
    /// this path is usable after output prepopulation has displaced the image.
    pub fn open_derived(cache: bald_input_cache_state::CacheRead<'_>, kind: ReuseStore) -> Option<Arc<Self>> {
        Self::open_store(cache, kind, cache.loaded().is_some())
    }
    /// For results whose keys prove every input independently of an output
    /// generation, including compiler links that deliberately veto null reuse.
    /// Callers must include their complete semantic input in every key.
    pub fn open_proven(cache: bald_input_cache_state::CacheRead<'_>, kind: ReuseStore) -> Option<Arc<Self>> {
        Self::open_store(cache, kind, true)
    }
    fn open_store(
        cache: bald_input_cache_state::CacheRead<'_>,
        kind: ReuseStore,
        compatible: bool,
    ) -> Option<Arc<Self>> {
        if !cache.replan_allowed() {
            return None;
        }
        let mut path = cache.cache_path()?.as_os_str().to_owned();
        path.push(format!(".{}-reuse", kind.name()));
        let path = PathBuf::from(path);
        let engine = engine_identity()?;
        let previous = compatible.then(|| Store::open(&path, engine)).flatten().unwrap_or_default();
        let warm = !previous.is_empty();
        Some(Arc::new(Self {
            path,
            engine,
            previous,
            next: Mutex::default(),
            state_items: Mutex::default(),
            retained: AtomicUsize::new(0),
            lookups: AtomicUsize::new(0),
            hits: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            relocated: AtomicUsize::new(0),
            planning: Mutex::default(),
            warm,
        }))
    }
    /// Full-output transformations contribute owned facts to one authoritative
    /// state root. Keep absence distinct from a complete empty component.
    pub fn stage_state_items(&self, mut items: Vec<StateItem>) {
        let mut pending = self.state_items.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = pending.as_mut() {
            previous.append(&mut items);
        } else {
            *pending = Some(items);
        }
    }
    /// Called once after all full-output transformations have joined.
    pub fn take_state_items(&self) -> Option<Vec<StateItem>> {
        self.state_items.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
    /// Retain a generated metadata payload; a hit skips its encoder entirely.
    pub fn generate<E>(
        &self,
        phase: PlanPhase,
        key: [u8; 16],
        build: impl FnOnce() -> Result<Vec<u8>, E>,
    ) -> Result<Arc<[u8]>, E> {
        if let Some(bytes) = self.probe_plan(phase, key) {
            self.accept_plan(phase, key, bytes.clone());
            return Ok(bytes);
        }
        let bytes: Arc<[u8]> = Arc::from(build()?);
        self.keep(key, Payload::Shared(bytes.clone()));
        Ok(bytes)
    }
    /// Reuse a single fixed-width analysis word, rebuilding malformed records.
    pub fn cached_word(&self, phase: PlanPhase, key: [u8; 16], build: impl FnOnce() -> u64) -> u64 {
        if let Some(bytes) = self.probe_plan(phase, key)
            && let Ok(word) = <[u8; 8]>::try_from(bytes.as_ref())
        {
            let value = u64::from_le_bytes(word);
            self.accept_plan(phase, key, bytes);
            return value;
        }
        let value = build();
        self.record(key, &value.to_le_bytes());
        value
    }
    pub fn probe_plan(&self, phase: PlanPhase, key: [u8; 16]) -> Option<Arc<[u8]>> {
        self.planning.lock().unwrap_or_else(|e| e.into_inner()).entry(phase).or_default().1 += 1;
        self.probe(key)
    }
    pub fn accept_plan(&self, phase: PlanPhase, key: [u8; 16], bytes: Arc<[u8]>) {
        self.planning.lock().unwrap_or_else(|e| e.into_inner()).entry(phase).or_default().0 += 1;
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
    /// Read immutable metadata staged in this publication, without treating it
    /// as a previous cache hit. Content-addressed callers still authenticate it.
    pub fn recorded(&self, key: [u8; 16]) -> Option<Arc<[u8]>> {
        let next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        Some(match next.get(&key)? {
            Payload::Shared(bytes) => bytes.clone(),
            Payload::Owned(bytes) => Arc::from(bytes.as_slice()),
        })
    }
    pub fn accept(&self, key: [u8; 16], bytes: Arc<[u8]>, relocated: bool) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        if relocated {
            self.relocated.fetch_add(1, Ordering::Relaxed);
        }
        self.keep(key, Payload::Shared(bytes));
    }
    pub fn reuse(&self, key: [u8; 16], destination: &mut [u8], relocated: bool) -> bool {
        let Some(bytes) = self.probe(key).filter(|v| v.len() == destination.len()) else {
            return false;
        };
        destination.copy_from_slice(&bytes);
        self.accept(key, bytes, relocated);
        true
    }
    #[cfg(test)]
    /// Replay a transformation and its disjoint side writes as one result.
    /// All lengths and ranges are checked before any destination is modified.
    fn reuse_ranges(&self, key: [u8; 16], output: &mut [u8], ranges: &[std::ops::Range<usize>]) -> bool {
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
    #[cfg(test)]
    fn record_ranges(&self, key: [u8; 16], output: &[u8], ranges: &[std::ops::Range<usize>]) {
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
    #[inline]
    fn next_retained(&self, len: usize) -> Option<usize> {
        let size = len.saturating_add(48);
        let total = self.retained.load(Ordering::Relaxed);
        (size <= LIMIT.saturating_sub(total).saturating_sub(56)).then(|| total + size)
    }
    fn keep(&self, key: [u8; 16], payload: Payload) {
        if payload.bytes().is_empty() {
            return;
        }
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        if next.contains_key(&key) {
            return;
        }
        let Some(total) = self.next_retained(payload.bytes().len()) else {
            return;
        };
        self.retained.store(total, Ordering::Relaxed);
        next.insert(key, payload);
    }
    pub fn record(&self, key: [u8; 16], bytes: &[u8]) {
        // Avoid a large allocation/copy that the current budget would reject.
        // `keep` still checks under the lock after concurrent recordings.
        if bytes.len() > 4 << 20 && self.next_retained(bytes.len()).is_none() {
            return;
        }
        self.keep(key, Payload::Shared(Arc::from(bytes)));
    }
    /// Retain an already-owned result without copying its payload again.
    pub fn record_shared(&self, key: [u8; 16], bytes: Arc<[u8]>) {
        if bytes.len() <= LIMIT - 104 {
            self.keep(key, Payload::Shared(bytes));
        }
    }
    /// Keep an encoder's allocation intact while sharing it with its consumer.
    pub fn record_owned(&self, key: [u8; 16], mut bytes: Vec<u8>) -> Arc<Vec<u8>> {
        if bytes.capacity() > bytes.len().saturating_mul(2).saturating_add(4096) {
            bytes.shrink_to_fit();
        }
        let bytes = Arc::new(bytes);
        self.keep(key, Payload::Owned(bytes.clone()));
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
        let pending = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let next = pending.iter().map(|(key, payload)| (*key, payload.bytes())).collect();
        if let Some(size) = self.previous.publish(&self.path, self.engine, next, retain_previous) {
            self.retained.store(size, Ordering::Relaxed);
        }
    }
    pub fn report_phase(&self, phase: &str) {
        if self.warm {
            report_line(format_args!(
                "bald: incremental {phase}: reused {} groups, rebuilt {} groups",
                self.hits.load(Ordering::Relaxed),
                self.lookups.load(Ordering::Relaxed).saturating_sub(self.hits.load(Ordering::Relaxed))
            ));
        }
    }
    pub fn account_plans(&self, phase: PlanPhase, hits: usize, rebuilt: usize) {
        let mut plans = self.planning.lock().unwrap_or_else(|e| e.into_inner());
        let entry = plans.entry(phase).or_default();
        entry.0 += hits;
        entry.1 += hits + rebuilt;
    }
    pub fn report_plans(&self) {
        if !self.warm {
            return;
        }
        for (phase, (hits, probes)) in self.planning.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            report_line(format_args!(
                "bald: incremental {phase}: reused {hits} groups, rebuilt {} groups",
                probes.saturating_sub(*hits)
            ));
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
            field(self).load(Ordering::Relaxed) + other.map_or(0, |s| field(s).load(Ordering::Relaxed))
        };
        let hits = sum(|s| &s.hits);
        report_line(format_args!(
            "bald: incremental replan: reused {} chunks ({} bytes; {} relocated), rebuilt {} chunks; planning dependencies checked",
            hits,
            sum(|s| &s.bytes),
            sum(|s| &s.relocated),
            sum(|s| &s.lookups).saturating_sub(hits)
        ));
    }
}

// The phases whose plan reuse a session counts and reports. Phases order
// by name, as reports list them: the variants are declared in that order,
// so comparing them compares integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlanPhase {
    AddressRegions,
    AddressRuns,
    ArchiveClosure,
    ArchiveOrder,
    Compression,
    DebugCuRanges,
    DebugCuSymbols,
    DebugIndex,
    Definitions,
    ExportMetadata,
    Gc,
    Icf,
    IcfCandidates,
    Layout,
    MachoIcfComponents,
    PeGcNodes,
    PeIcfComponents,
    ScriptExpressions,
}
impl PlanPhase {
    pub const fn name(self) -> &'static str {
        match self {
            Self::AddressRegions => "address-regions",
            Self::AddressRuns => "address-runs",
            Self::ArchiveClosure => "archive-closure",
            Self::ArchiveOrder => "archive-order",
            Self::Compression => "compression",
            Self::DebugCuRanges => "debug-cu-ranges",
            Self::DebugCuSymbols => "debug-cu-symbols",
            Self::DebugIndex => "debug-index",
            Self::Definitions => "definitions",
            Self::ExportMetadata => "export-metadata",
            Self::Gc => "gc",
            Self::Icf => "icf",
            Self::IcfCandidates => "icf-candidates",
            Self::Layout => "layout",
            Self::MachoIcfComponents => "macho-icf-components",
            Self::PeGcNodes => "pe-gc-nodes",
            Self::PeIcfComponents => "pe-icf-components",
            Self::ScriptExpressions => "script-expressions",
        }
    }
}
impl std::fmt::Display for PlanPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

// The reuse stores beside a relink cache, one file each.

/// Which reuse store a session opens: `<cache>.<name>-reuse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReuseStore {
    Elf,
    ElfArchives,
    ElfCompression,
    ElfDebugIndex,
    ElfDebugNameCompression,
    ElfLayout,
    ElfPartial,
    ElfPartialCompression,
    ElfPartialScript,
    Macho,
    MachoArchives,
    MachoPartial,
    Pe,
    Wasm,
    WasmArchiveOrder,
    /// A store a test or benchmark keeps to itself.
    Scratch(&'static str),
}

impl ReuseStore {
    /// [`crate::Session::open_proven`] for this store.
    pub fn open_proven(self, cache: bald_input_cache_state::CacheRead<'_>) -> Option<std::sync::Arc<crate::Session>> {
        crate::Session::open_proven(cache, self)
    }
    /// [`crate::Session::open_derived`] for this store.
    pub fn open_derived(self, cache: bald_input_cache_state::CacheRead<'_>) -> Option<std::sync::Arc<crate::Session>> {
        crate::Session::open_derived(cache, self)
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::ElfArchives => "elf-archives",
            Self::ElfCompression => "elf-compression",
            Self::ElfDebugIndex => "elf-debug-index",
            Self::ElfDebugNameCompression => "elf-debug-name-compression",
            Self::ElfLayout => "elf-layout",
            Self::ElfPartial => "elf-partial",
            Self::ElfPartialCompression => "elf-partial-compression",
            Self::ElfPartialScript => "elf-partial-script",
            Self::Macho => "macho",
            Self::MachoArchives => "macho-archives",
            Self::MachoPartial => "macho-partial",
            Self::Pe => "pe",
            Self::Wasm => "wasm",
            Self::WasmArchiveOrder => "wasm-archive-order",
            Self::Scratch(name) => name,
        }
    }
}

#[cfg(test)]
mod tests;
