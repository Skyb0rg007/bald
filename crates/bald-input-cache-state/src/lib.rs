use bald_input_cache_format::{CacheHeader, GcPreParts, Loaded, MergeScanSec, load};
use bald_input_cache_io::{touch_modified, write_at};
use bald_input_cache_types::{FdeOutputSlot, SectionCopyRecord, SymbolSlot};
use bald_input_types::{
    CacheRecordId, DynamicSymbolId, GsymMeta, SectionNameLength, SymbolTableId,
};
use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputMetadataKind {
    BuildId,
    SymbolTable,
    DynamicSymbolTable,
}

impl fmt::Display for OutputMetadataKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BuildId => "build-ID",
            Self::SymbolTable => "symbol table",
            Self::DynamicSymbolTable => "dynamic-symbol table",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheInvariantError {
    DuplicateOutputMetadata(OutputMetadataKind),
    UnknownRecord { index: usize, registered: usize },
    RecordingAlreadyFinished,
}

impl fmt::Display for CacheInvariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DuplicateOutputMetadata(kind) => {
                write!(f, "cache {kind} metadata was published twice")
            }
            Self::UnknownRecord { index, registered } => write!(
                f,
                "cache record ID {index} was never registered ({registered} records exist)"
            ),
            Self::RecordingAlreadyFinished => f.write_str("cache recording was already finished"),
        }
    }
}

impl std::error::Error for CacheInvariantError {}

/// Immutable access to the cache loaded at link startup.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct CacheRead<'link>(Option<&'link CacheSession<'link>>);

/// Access used by a full link to record the next warm-cache generation.
/// Recording includes read access because parse-derived tables are probed
/// before their replacements are recorded.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct CacheRecorder<'link>(Option<&'link CacheSession<'link>>);

/// Lifecycle capability used by fast-relink commits and teardown.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct CacheCommit<'link>(Option<&'link CacheSession<'link>>);

/// Capabilities created once beside the owned session. Downstream APIs accept
/// only the member needed by their phase rather than the whole cache session.
#[derive(Clone, Copy)]
pub struct CacheHandles<'link> {
    recorder: CacheRecorder<'link>,
    commit: CacheCommit<'link>,
}

impl<'link> CacheHandles<'link> {
    #[inline]
    pub fn new(session: Option<&'link CacheSession<'link>>) -> Self {
        Self {
            recorder: CacheRecorder(session),
            commit: CacheCommit(session),
        }
    }

    #[inline]
    pub fn recorder(self) -> CacheRecorder<'link> {
        self.recorder
    }

    #[inline]
    pub fn commit(self) -> CacheCommit<'link> {
        self.commit
    }
}

impl<'link> CacheRead<'link> {
    #[inline]
    pub fn is_enabled(self) -> bool {
        self.0.is_some()
    }

    #[inline]
    pub fn loaded(self) -> Option<&'link Loaded<'link>> {
        self.0.and_then(CacheSession::loaded)
    }

    #[inline]
    pub fn output_path(self) -> Option<&'link std::path::Path> {
        self.0.map(CacheSession::output_path)
    }
    pub fn cache_path(self) -> Option<&'link std::path::Path> {
        self.0.map(CacheSession::cache_path)
    }
}

impl<'link> CacheRecorder<'link> {
    #[inline]
    pub const fn disabled() -> Self {
        Self(None)
    }

    #[inline]
    pub fn read(self) -> CacheRead<'link> {
        CacheRead(self.0)
    }

    #[inline]
    pub fn is_enabled(self) -> bool {
        self.0.is_some()
    }
}

impl Default for CacheRecorder<'_> {
    fn default() -> Self {
        Self::disabled()
    }
}

impl<'link> CacheCommit<'link> {
    #[inline]
    pub fn read(self) -> CacheRead<'link> {
        CacheRead(self.0)
    }

    #[inline]
    pub fn cache_path(self) -> Option<&'link std::path::Path> {
        self.0.map(CacheSession::cache_path)
    }

    #[inline]
    pub fn output_path(self) -> Option<&'link std::path::Path> {
        self.0.map(CacheSession::output_path)
    }

    #[inline]
    pub fn name_hash_keys(self) -> Option<&'link bald_input_name::NameHashKeys> {
        self.0.map(CacheSession::name_hash_keys)
    }
}

const _: [(); std::mem::size_of::<Option<&CacheSession<'_>>>()] =
    [(); std::mem::size_of::<CacheRead<'_>>()];
const _: [(); std::mem::size_of::<Option<&CacheSession<'_>>>()] =
    [(); std::mem::size_of::<CacheRecorder<'_>>()];
const _: [(); std::mem::size_of::<Option<&CacheSession<'_>>>()] =
    [(); std::mem::size_of::<CacheCommit<'_>>()];

#[inline]
fn ignore_best_effort_io<T>(_result: std::io::Result<T>) {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArgumentIdentity {
    args_hash: u64,
    rename_args_hash: u64,
}

impl ArgumentIdentity {
    pub fn args_hash(self) -> u64 {
        self.args_hash
    }

    pub fn rename_args_hash(self) -> u64 {
        self.rename_args_hash
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildIdKind {
    Hash,
    Hex,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BuildIdRecord {
    descriptor_offset: u64,
    descriptor_len: u32,
    kind: BuildIdKind,
}

impl BuildIdRecord {
    pub fn new(descriptor_offset: u64, descriptor_len: u32, kind: BuildIdKind) -> Self {
        Self {
            descriptor_offset,
            descriptor_len,
            kind,
        }
    }

    pub fn descriptor_offset(self) -> u64 {
        self.descriptor_offset
    }

    pub fn descriptor_len(self) -> u32 {
        self.descriptor_len
    }

    pub fn wire_kind(self) -> u8 {
        match self.kind {
            BuildIdKind::Hash => 1,
            BuildIdKind::Hex => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutputSymbolTables {
    symtab_offset: Option<u64>,
    dynsym_offset: Option<u64>,
}

/// Output facts captured together when cache recording enters its finished
/// phase. Individual fields remain optional because stripped output, static
/// output, and links without a build ID are all valid states.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutputMetadataSnapshot {
    build_id: Option<BuildIdRecord>,
    symbol_tables: OutputSymbolTables,
}

impl OutputMetadataSnapshot {
    pub fn build_id(self) -> Option<BuildIdRecord> {
        self.build_id
    }

    pub fn symbol_tables(self) -> OutputSymbolTables {
        self.symbol_tables
    }
}

impl OutputSymbolTables {
    pub fn symtab_offset(self) -> Option<u64> {
        self.symtab_offset
    }

    pub fn dynsym_offset(self) -> Option<u64> {
        self.dynsym_offset
    }
}

pub struct Record<'link> {
    pub path: &'link str,
    pub size: u64,
    pub mtime_ns: u64,
    pub nsyms: u32,
    pub first_global: u32,
    pub strtab_len: u64,
    pub symtab_hash: u64,
    pub meta: &'link [GsymMeta],
    pub sig: &'link [GsymMeta],
    pub seclens: &'link [SectionNameLength],
    pub gcpre: Option<GcPreParts<'link>>,
    pub mergescan: Vec<MergeScanSec<'link>>,
    /// The file's mapped bytes, for the teardown child's fingerprinting.
    pub data: &'link [u8],
    /// Output placements of this file's copied sections, recorded by the
    /// write phase.
    pub jobs: Vec<SectionCopyRecord>,
    /// (input symbol index, output symtab entry index), recorded by the
    /// write phase for the st_size drift repair.
    pub sym_slots: Vec<SymbolSlot<SymbolTableId>>,
    /// (FDE's section-relative input offset, absolute output offset of its
    /// pc_range field), recorded by the eh_frame writer.
    pub fde_slots: Vec<FdeOutputSlot>,
    /// (input symbol index, output dynsym entry index), recorded by the
    /// dynamic writer for exported-symbol st_size repair.
    pub dynsym_slots: Vec<SymbolSlot<DynamicSymbolId>>,
}

/// Configuration fixed before input expansion begins.
struct CacheConfiguration<'link> {
    cache_path: PathBuf,
    output_path: PathBuf,
    name_hash_keys: &'link bald_input_name::NameHashKeys,
    loaded: Option<Loaded<'link>>,
    arguments: ArgumentIdentity,
    incremental: bool,
}

/// Parallel full-link recording, consumed once by the teardown child.
struct CacheRecording<'link> {
    pending_records: Mutex<PendingRecords<'link>>,
    notes: Mutex<Vec<Note<'link>>>,
    /// Library-search probes that found nothing. A file appearing at one of
    /// these paths re-routes `-l` resolution, so null relinks recheck them.
    misses: Mutex<Vec<String>>,
    output: OutputMetadata,
    /// First violated recording contract. Workers publish failures here;
    /// the link boundary checks it once after they have joined.
    invariant_error: Mutex<Option<CacheInvariantError>>,
    finished: AtomicBool,
}

/// Flags that really can change from multiple link workers.
struct CacheStatus {
    null_allowed: AtomicBool,
    fast_relink_committed: AtomicBool,
    stale: AtomicBool,
}

/// Output facts published by independent write tasks. They share one small
/// state object so teardown takes one coherent post-write snapshot instead
/// of consulting independently initialized cells.
#[derive(Default)]
struct OutputMetadata {
    state: Mutex<OutputMetadataSnapshot>,
}

impl OutputMetadata {
    fn record_build_id(
        &self,
        finished: &AtomicBool,
        record: BuildIdRecord,
    ) -> Result<(), CacheInvariantError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_recording(finished)?;
        if state.build_id.replace(record).is_some() {
            return Err(CacheInvariantError::DuplicateOutputMetadata(
                OutputMetadataKind::BuildId,
            ));
        }
        Ok(())
    }

    fn record_symtab(&self, finished: &AtomicBool, offset: u64) -> Result<(), CacheInvariantError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_recording(finished)?;
        if state.symbol_tables.symtab_offset.replace(offset).is_some() {
            return Err(CacheInvariantError::DuplicateOutputMetadata(
                OutputMetadataKind::SymbolTable,
            ));
        }
        Ok(())
    }

    fn record_dynsym(&self, finished: &AtomicBool, offset: u64) -> Result<(), CacheInvariantError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ensure_recording(finished)?;
        if state.symbol_tables.dynsym_offset.replace(offset).is_some() {
            return Err(CacheInvariantError::DuplicateOutputMetadata(
                OutputMetadataKind::DynamicSymbolTable,
            ));
        }
        Ok(())
    }

    fn snapshot(&self) -> OutputMetadataSnapshot {
        *self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[inline]
fn ensure_recording(finished: &AtomicBool) -> Result<(), CacheInvariantError> {
    if finished.load(Ordering::Acquire) {
        Err(CacheInvariantError::RecordingAlreadyFinished)
    } else {
        Ok(())
    }
}

/// Link-owned cache context. Its configuration is immutable, parallel
/// recording is drained once, and only the three cross-worker flags remain
/// atomic.
pub struct CacheSession<'link> {
    configuration: CacheConfiguration<'link>,
    recording: CacheRecording<'link>,
    status: CacheStatus,
}

#[derive(Default)]
struct PendingRecords<'link> {
    entries: Vec<Record<'link>>,
}

impl<'link> PendingRecords<'link> {
    fn record_mut(
        &mut self,
        record: CacheRecordId,
    ) -> Result<&mut Record<'link>, CacheInvariantError> {
        let registered = self.entries.len();
        self.entries
            .get_mut(record.index())
            .ok_or(CacheInvariantError::UnknownRecord {
                index: record.index(),
                registered,
            })
    }
}

impl<'link> CacheSession<'link> {
    fn new(
        cache_path: PathBuf,
        output_path: PathBuf,
        name_hash_keys: &'link bald_input_name::NameHashKeys,
        loaded: Option<Loaded<'link>>,
        args_hash: u64,
        rename_args_hash: u64,
        incremental: bool,
    ) -> Self {
        Self {
            configuration: CacheConfiguration {
                cache_path,
                output_path,
                name_hash_keys,
                loaded,
                arguments: ArgumentIdentity {
                    args_hash,
                    rename_args_hash,
                },
                incremental,
            },
            recording: CacheRecording {
                pending_records: Mutex::new(PendingRecords::default()),
                notes: Mutex::new(Vec::new()),
                misses: Mutex::new(Vec::new()),
                output: OutputMetadata::default(),
                invariant_error: Mutex::new(None),
                finished: AtomicBool::new(false),
            },
            status: CacheStatus {
                null_allowed: AtomicBool::new(true),
                fast_relink_committed: AtomicBool::new(false),
                stale: AtomicBool::new(false),
            },
        }
    }

    fn cache_path(&self) -> &std::path::Path {
        &self.configuration.cache_path
    }

    fn output_path(&self) -> &std::path::Path {
        &self.configuration.output_path
    }

    fn name_hash_keys(&self) -> &bald_input_name::NameHashKeys {
        self.configuration.name_hash_keys
    }

    fn loaded(&self) -> Option<&Loaded<'link>> {
        self.configuration.loaded.as_ref()
    }

    fn with_record_mut<T>(
        &self,
        record: CacheRecordId,
        update: impl FnOnce(&mut Record<'link>) -> T,
    ) -> Option<T> {
        let mut pending = self
            .recording
            .pending_records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(error) = self.ensure_recording() {
            self.record_invariant(error);
            return None;
        }
        match pending.record_mut(record) {
            Ok(record) => Some(update(record)),
            Err(error) => {
                self.record_invariant(error);
                None
            }
        }
    }

    #[inline]
    fn ensure_recording(&self) -> Result<(), CacheInvariantError> {
        ensure_recording(&self.recording.finished)
    }

    #[cold]
    fn record_invariant(&self, error: CacheInvariantError) {
        let mut first = self
            .recording
            .invariant_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if first.is_none() {
            *first = Some(error);
        }
    }

    fn invariant_error(&self) -> Option<CacheInvariantError> {
        *self
            .recording
            .invariant_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Every file this link opened as input: path, size, mtime_ns, and the
/// mapped bytes (so best-effort persistence — in the teardown child, off every critical
/// path — can record a content hash; see the null link's mtime-tolerant
/// re-verification). Order is nondeterministic (parallel expansion) and
/// deduplicated during persistence.
pub struct Note<'link> {
    pub path: String,
    pub size: u64,
    pub mtime_ns: u64,
    pub data: &'link [u8],
}
pub fn note_input<'link>(
    cache: CacheRecorder<'link>,
    path: &str,
    data: &'link [u8],
    mtime_ns: u64,
) {
    if let Some(session) = cache.0 {
        // Poison is not propagated here or anywhere else in this file: a poisoned
        // lock means another thread ALREADY panicked, and unwrapping would bury
        // that first failure under a second one. Take the guard and let the
        // original error surface.
        session
            .recording
            .notes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Note {
                path: path.to_owned(),
                size: data.len() as u64,
                mtime_ns,
                data,
            });
    }
}

pub fn note_miss(cache: CacheRecorder<'_>, path: &std::path::Path) {
    if let Some(session) = cache.0 {
        session
            .recording
            .misses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(path.to_string_lossy().into_owned());
    }
}

/// Whether the successful full-link teardown is about to rewrite the cache
/// and therefore needs the positional-input manifest. Keeping this lazy
/// avoids allocating and filling a second many-object vector on every strict
/// null link.
pub fn needs_direct_inputs(cache: CacheCommit<'_>) -> bool {
    let Some(session) = cache.0 else {
        return false;
    };
    if fast_relink_committed(cache.read()) {
        return false;
    }
    let eff_args = if session.status.null_allowed.load(Ordering::Relaxed) {
        session.configuration.arguments.args_hash
    } else {
        0
    };
    let stored = session.loaded();
    session.status.stale.load(Ordering::Relaxed)
        || stored.is_none_or(|loaded| {
            loaded.args_hash != eff_args || (loaded.notes.is_empty() && eff_args != 0)
        })
}

pub fn veto_null(cache: CacheRecorder<'_>) {
    if let Some(session) = cache.0 {
        session.status.null_allowed.store(false, Ordering::Relaxed);
    }
}

pub fn args_identity(cache: CacheRead<'_>) -> Option<ArgumentIdentity> {
    cache.0.map(|session| session.configuration.arguments)
}

pub fn null_allowed(cache: CacheRead<'_>) -> bool {
    cache
        .0
        .is_some_and(|session| session.status.null_allowed.load(Ordering::Relaxed))
}

pub fn mark_fast_relink_committed(cache: CacheCommit<'_>) {
    if let Some(session) = cache.0 {
        session
            .status
            .fast_relink_committed
            .store(true, Ordering::Relaxed);
    }
}

pub fn fast_relink_committed(cache: CacheRead<'_>) -> bool {
    cache
        .0
        .is_some_and(|session| session.status.fast_relink_committed.load(Ordering::Relaxed))
}

pub fn mark_cache_stale(cache: CacheRecorder<'_>) {
    if let Some(session) = cache.0 {
        session.status.stale.store(true, Ordering::Relaxed);
    }
}

pub fn cache_stale(cache: CacheRead<'_>) -> bool {
    cache
        .0
        .is_some_and(|session| session.status.stale.load(Ordering::Relaxed))
}

/// The output's build-id descriptor placement, recorded by the write phase
/// so a patch can recompute a content-hash id in place.
pub fn record_build_id(cache: CacheRecorder<'_>, record: BuildIdRecord) {
    if let Some(session) = cache.0
        && let Err(error) = session
            .recording
            .output
            .record_build_id(&session.recording.finished, record)
    {
        session.record_invariant(error);
    }
}

/// Output placements of one file's copied sections, recorded by the write
/// phase for the patch path. Ignored for paths without a record (archive
/// members, DSOs).
pub fn record_jobs(
    cache: CacheRecorder<'_>,
    record: Option<CacheRecordId>,
    jobs: Vec<SectionCopyRecord>,
) {
    if let (Some(session), Some(record)) = (cache.0, record) {
        session.with_record_mut(record, |record| record.jobs = jobs);
    }
}

/// The output symtab's file offset for st_size drift repairs.
pub fn record_symtab_base(cache: CacheRecorder<'_>, off: u64) {
    if let Some(session) = cache.0
        && let Err(error) = session
            .recording
            .output
            .record_symtab(&session.recording.finished, off)
    {
        session.record_invariant(error);
    }
}

pub fn record_dynsym_base(cache: CacheRecorder<'_>, off: u64) {
    if let Some(session) = cache.0
        && let Err(error) = session
            .recording
            .output
            .record_dynsym(&session.recording.finished, off)
    {
        session.record_invariant(error);
    }
}

/// (input symbol index -> output DYNSYM entry index) for one file's
/// exported symbols. Completeness matters for soundness: the writer records
/// every dynsym entry whose definition is a regular object symbol, so a
/// drifted global ABSENT from this map is proven un-exported.
pub fn record_dynsym_slots(
    cache: CacheRecorder<'_>,
    record: Option<CacheRecordId>,
    slots: Vec<SymbolSlot<DynamicSymbolId>>,
) {
    if let (Some(session), Some(record)) = (cache.0, record) {
        session.with_record_mut(record, |record| record.dynsym_slots = slots);
    }
}

/// (FDE input offset -> output file offset of the emitted record) for one
/// file's .eh_frame contributions.
pub fn record_fde_slots(
    cache: CacheRecorder<'_>,
    record: Option<CacheRecordId>,
    slots: Vec<FdeOutputSlot>,
) {
    if let (Some(session), Some(record)) = (cache.0, record) {
        session.with_record_mut(record, |record| record.fde_slots = slots);
    }
}

/// (input symbol index -> output symtab entry index) for one file.
pub fn record_symtab_slots(
    cache: CacheRecorder<'_>,
    record: Option<CacheRecordId>,
    slots: Vec<SymbolSlot<SymbolTableId>>,
) {
    if let (Some(session), Some(record)) = (cache.0, record) {
        session.with_record_mut(record, |record| record.sym_slots = slots);
    }
}

/// True when the write phase should spend effort recording patch-support
/// state that only the --incremental patcher consumes.
pub fn incremental_enabled(cache: CacheRead<'_>) -> bool {
    cache
        .0
        .is_some_and(|session| session.configuration.incremental)
}

/// Attach cached gc-precompute data to a pending input record.
/// Returns false for inputs that are intentionally not cacheable.
pub fn set_record_gcpre<'link>(
    cache: CacheRecorder<'link>,
    record: Option<CacheRecordId>,
    parts: GcPreParts<'link>,
) -> bool {
    let Some((session, record)) = cache.0.zip(record) else {
        return false;
    };
    session
        .with_record_mut(record, |record| record.gcpre = Some(parts))
        .is_some()
}

/// Attach one pass's merge scans while taking each pending-record lock once.
/// Returns whether at least one cacheable record missed.
pub fn append_record_merge_scans<'link>(
    cache: CacheRecorder<'link>,
    entries: impl Iterator<Item = (Option<CacheRecordId>, MergeScanSec<'link>, bool)>,
) -> bool {
    let Some(session) = cache.0 else {
        return false;
    };
    let mut pending = session
        .recording
        .pending_records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Err(error) = session.ensure_recording() {
        session.record_invariant(error);
        return false;
    }
    let mut any_miss = false;
    for (record, section, hit) in entries {
        let Some(record) = record else {
            continue;
        };
        let entry = match pending.record_mut(record) {
            Ok(entry) => entry,
            Err(error) => {
                session.record_invariant(error);
                break;
            }
        };
        any_miss |= !hit;
        entry.mergescan.push(section);
    }
    any_miss
}

/// Add a parsed input to the set written by the teardown child.
pub fn push_record<'link>(
    cache: CacheRecorder<'link>,
    record: Record<'link>,
) -> Option<CacheRecordId> {
    let session = cache.0?;
    let mut pending = session
        .recording
        .pending_records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Err(error) = session.ensure_recording() {
        session.record_invariant(error);
        return None;
    }
    let Some(id) = CacheRecordId::from_index(pending.entries.len()) else {
        session.status.null_allowed.store(false, Ordering::Relaxed);
        session.status.stale.store(true, Ordering::Relaxed);
        return None;
    };
    pending.entries.push(record);
    Some(id)
}

/// Check failures published by parallel recording workers after they join.
/// This keeps error plumbing out of per-file hot loops while still refusing
/// to report a successful link whose cache phase violated its contract.
pub fn validate_recording(cache: CacheCommit<'_>) -> Result<(), CacheInvariantError> {
    match cache.0.and_then(CacheSession::invariant_error) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Owned teardown payload.
pub struct PendingCacheData<'link> {
    pub records: Vec<Record<'link>>,
    pub notes: Vec<Note<'link>>,
    pub misses: Vec<String>,
    pub direct_inputs: Vec<&'link str>,
    pub output: OutputMetadataSnapshot,
}

/// Teardown capability produced only after all recording workers have joined.
/// Constructing it is the single transition out of the recording phase.
pub struct FinalizedCache<'link> {
    cache: CacheCommit<'link>,
    pending: PendingCacheData<'link>,
}

impl<'link> FinalizedCache<'link> {
    pub fn into_parts(self) -> (CacheCommit<'link>, PendingCacheData<'link>) {
        (self.cache, self.pending)
    }
}

pub fn finish_recording<'link>(
    cache: CacheCommit<'link>,
    direct_inputs: Vec<&'link str>,
) -> Result<FinalizedCache<'link>, CacheInvariantError> {
    let Some(session) = cache.0 else {
        return Ok(FinalizedCache {
            cache,
            pending: PendingCacheData {
                records: Vec::new(),
                notes: Vec::new(),
                misses: Vec::new(),
                direct_inputs,
                output: OutputMetadataSnapshot::default(),
            },
        });
    };
    session
        .recording
        .finished
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| CacheInvariantError::RecordingAlreadyFinished)?;
    if let Some(error) = session.invariant_error() {
        return Err(error);
    }
    let mut pending = session
        .recording
        .pending_records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let records = std::mem::take(&mut pending.entries);
    drop(pending);
    let notes = std::mem::take(
        &mut *session
            .recording
            .notes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    let misses = std::mem::take(
        &mut *session
            .recording
            .misses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    let output = session.recording.output.snapshot();
    Ok(FinalizedCache {
        cache,
        pending: PendingCacheData {
            records,
            notes,
            misses,
            direct_inputs,
            output,
        },
    })
}

/// Resolve the cache location for this link and load any existing cache.
/// Call before input expansion. Never fails: a missing, torn, or
/// mismatched cache file reads as absent.
pub fn open_for_output<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    mode: &bald_env::CacheMode,
    output: &std::path::Path,
    args_hash: u64,
    rename_args_hash: u64,
    incremental: bool,
) -> Option<CacheSession<'link>> {
    let path = match mode {
        bald_env::CacheMode::Disabled => return None,
        bald_env::CacheMode::Path(path) => path.clone(),
        bald_env::CacheMode::Default => {
            let mut s = output.as_os_str().to_owned();
            s.push(".bald-cache");
            PathBuf::from(s)
        }
    };
    let loaded = load(storage, &path);
    let name_hash_keys = storage.name_hash().keys();
    // Zero is the disabled sentinel in the on-disk format. Preserve real
    // hashes that happen to land there by nudging them during the one setup
    // transition rather than relying on later setter ordering.
    let args_hash = if args_hash == 0 { 1 } else { args_hash };
    let rename_args_hash = if rename_args_hash == 0 {
        1
    } else {
        rename_args_hash
    };
    Some(CacheSession::new(
        path,
        output.to_path_buf(),
        name_hash_keys,
        loaded,
        args_hash,
        rename_args_hash,
        incremental,
    ))
}

/// Update a routing hint that never affects link correctness. Failure merely
/// leaves the previous hint in place, so this operation is deliberately
/// best-effort.
pub fn set_recent_fast_relink_best_effort(cache: CacheCommit<'_>, value: bool) {
    let Some(path) = cache.0.map(CacheSession::cache_path) else {
        return;
    };
    let Ok(file) = std::fs::OpenOptions::new().write(true).open(path) else {
        return;
    };
    let patch = CacheHeader::recent_relink_patch(value);
    ignore_best_effort_io(write_at(&file, patch.bytes(), patch.offset() as u64));
}

/// Force the output's dirty pages to disk BEFORE recording its stat.
/// mmap-dirtied pages update the file's mtime again at kernel WRITEBACK
/// time — up to dirty_expire (~30 s) after the link — so a stat taken
/// before writeback silently expires and every later null check would
/// fall back to a full link. Syncing first (in the teardown child for
/// full links, on the short patch path for patches) makes the recorded
/// mtime final. Then give it a precise timestamp: the kernel's coarse write
/// timestamp can otherwise survive a subsequent write within the same tick.
/// Errors are ignored: a failed sync just means the fast
/// path re-arms on the next link.
pub fn sync_output_best_effort(cache: CacheCommit<'_>) {
    if let Some(out) = cache.0.map(CacheSession::output_path)
        && let Ok(file) = std::fs::File::open(out)
    {
        ignore_best_effort_io(file.sync_data());
        ignore_best_effort_io(touch_modified(out));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_symbol_tables_represent_each_table_independently() {
        let output = OutputMetadata::default();
        let finished = AtomicBool::new(false);
        output.record_dynsym(&finished, 0x2400).unwrap();
        assert_eq!(
            output.snapshot().symbol_tables(),
            OutputSymbolTables {
                symtab_offset: None,
                dynsym_offset: Some(0x2400),
            }
        );

        output.record_symtab(&finished, 0x4800).unwrap();
        assert_eq!(
            output.snapshot().symbol_tables(),
            OutputSymbolTables {
                symtab_offset: Some(0x4800),
                dynsym_offset: Some(0x2400),
            }
        );
    }

    #[test]
    fn build_id_is_absent_until_published_as_one_record() {
        let output = OutputMetadata::default();
        let finished = AtomicBool::new(false);
        assert_eq!(output.snapshot().build_id(), None);
        let record = BuildIdRecord::new(0x120, 20, BuildIdKind::Hash);
        output.record_build_id(&finished, record).unwrap();
        assert_eq!(output.snapshot().build_id(), Some(record));
    }

    #[test]
    fn output_metadata_rejects_a_second_publication() {
        let output = OutputMetadata::default();
        let finished = AtomicBool::new(false);
        output
            .record_build_id(&finished, BuildIdRecord::new(0x120, 20, BuildIdKind::Hash))
            .unwrap();
        assert_eq!(
            output.record_build_id(&finished, BuildIdRecord::new(0x220, 16, BuildIdKind::Hex),),
            Err(CacheInvariantError::DuplicateOutputMetadata(
                OutputMetadataKind::BuildId
            ))
        );
    }

    #[test]
    fn pending_records_reject_an_unknown_typed_id() {
        let mut pending = PendingRecords::default();
        let record = CacheRecordId::from_index(0).unwrap();
        assert!(matches!(
            pending.record_mut(record),
            Err(CacheInvariantError::UnknownRecord {
                index: 0,
                registered: 0
            })
        ));
    }

    #[test]
    fn output_metadata_rejects_recording_after_finish() {
        let output = OutputMetadata::default();
        let finished = AtomicBool::new(true);
        assert_eq!(
            output.record_symtab(&finished, 0x4800),
            Err(CacheInvariantError::RecordingAlreadyFinished)
        );
    }

    #[test]
    fn worker_invariant_is_reported_at_the_join_boundary() {
        let names = bald_input_name::NameHashContext::default();
        let session = CacheSession::new(
            PathBuf::from("cache"),
            PathBuf::from("output"),
            names.keys(),
            None,
            1,
            1,
            false,
        );
        let handles = CacheHandles::new(Some(&session));
        record_build_id(
            handles.recorder(),
            BuildIdRecord::new(0x120, 20, BuildIdKind::Hash),
        );
        record_build_id(
            handles.recorder(),
            BuildIdRecord::new(0x220, 16, BuildIdKind::Hex),
        );
        assert_eq!(
            validate_recording(handles.commit()),
            Err(CacheInvariantError::DuplicateOutputMetadata(
                OutputMetadataKind::BuildId
            ))
        );
    }
}
