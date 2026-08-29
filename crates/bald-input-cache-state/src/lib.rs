use bald_input_cache_format::{CacheHeader, GcPreParts, Loaded, MergeScanSec, load};
use bald_input_cache_io::write_at;
use bald_input_types::{
    CacheRecordId, DynamicSymbolId, FdeOutputSlot, GsymMeta, SectionId, SectionNameLength,
    SymbolSlot, SymbolTableId,
};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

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
    /// write phase: (shndx, out_off, size).
    pub jobs: Vec<(SectionId, u64, u64)>,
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

/// Immutable cache context installed atomically at the beginning of a link.
/// Keeping paths and the loaded mapping in one value makes a partially
/// initialized cache state unrepresentable.
pub struct CacheSession<'link> {
    cache_path: PathBuf,
    output_path: PathBuf,
    name_hash_keys: &'link bald_input_name::NameHashKeys,
    loaded: Option<Loaded<'link>>,
    pending_records: Mutex<PendingRecords<'link>>,
    notes: Mutex<Vec<Note<'link>>>,
    /// Library-search probes that found nothing. A file appearing at one of
    /// these paths re-routes `-l` resolution, so null relinks recheck them.
    misses: Mutex<Vec<String>>,
    args_hash: AtomicU64,
    rename_args_hash: AtomicU64,
    direct_inputs: Mutex<Vec<&'link str>>,
    null_allowed: AtomicBool,
    lifecycle: AtomicU8,
    cache_stale: AtomicBool,
    build_id_offset: AtomicU64,
    build_id_len: AtomicU32,
    build_id_kind: AtomicU8,
    incremental: AtomicBool,
    symtab_offset: AtomicU64,
    has_dynsym: AtomicBool,
    dynsym_offset: AtomicU64,
}

#[derive(Default)]
struct PendingRecords<'link> {
    entries: Vec<Record<'link>>,
}

impl<'link> CacheSession<'link> {
    fn new(
        cache_path: PathBuf,
        output_path: PathBuf,
        name_hash_keys: &'link bald_input_name::NameHashKeys,
        loaded: Option<Loaded<'link>>,
        args_hash: u64,
        rename_args_hash: u64,
    ) -> Self {
        Self {
            cache_path,
            output_path,
            name_hash_keys,
            loaded,
            pending_records: Mutex::new(PendingRecords::default()),
            notes: Mutex::new(Vec::new()),
            misses: Mutex::new(Vec::new()),
            args_hash: AtomicU64::new(args_hash),
            rename_args_hash: AtomicU64::new(rename_args_hash),
            direct_inputs: Mutex::new(Vec::new()),
            null_allowed: AtomicBool::new(true),
            lifecycle: AtomicU8::new(CacheLifecycle::Recording as u8),
            cache_stale: AtomicBool::new(false),
            build_id_offset: AtomicU64::new(0),
            build_id_len: AtomicU32::new(0),
            build_id_kind: AtomicU8::new(0),
            incremental: AtomicBool::new(false),
            symtab_offset: AtomicU64::new(0),
            has_dynsym: AtomicBool::new(false),
            dynsym_offset: AtomicU64::new(0),
        }
    }

    fn cache_path(&self) -> &std::path::Path {
        &self.cache_path
    }

    fn output_path(&self) -> &std::path::Path {
        &self.output_path
    }

    fn name_hash_keys(&self) -> &bald_input_name::NameHashKeys {
        self.name_hash_keys
    }

    fn loaded(&self) -> Option<&Loaded<'link>> {
        self.loaded.as_ref()
    }

    fn with_record_mut<T>(
        &self,
        record: CacheRecordId,
        update: impl FnOnce(&mut Record<'link>) -> T,
    ) -> Option<T> {
        let mut pending = self
            .pending_records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.entries.get_mut(record.index()).map(update)
    }

    fn update_record(&self, record: CacheRecordId, update: impl FnOnce(&mut Record<'link>)) {
        let _ = self.with_record_mut(record, update);
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CacheLifecycle {
    Recording,
    FastRelinkCommitted,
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
            .misses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(path.to_string_lossy().into_owned());
    }
}

pub fn set_direct_inputs<'link>(cache: CacheCommit<'link>, inputs: Vec<&'link str>) {
    if let Some(session) = cache.0 {
        *session
            .direct_inputs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = inputs;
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
    let eff_args = if session.null_allowed.load(Ordering::Relaxed) {
        session.args_hash.load(Ordering::Relaxed)
    } else {
        0
    };
    let stored = session.loaded();
    session.cache_stale.load(Ordering::Relaxed)
        || stored.is_none_or(|loaded| {
            loaded.args_hash != eff_args || (loaded.notes.is_empty() && eff_args != 0)
        })
}

pub fn veto_null(cache: CacheRecorder<'_>) {
    if let Some(session) = cache.0 {
        session.null_allowed.store(false, Ordering::Relaxed);
    }
}

pub fn args_identity(cache: CacheRead<'_>) -> (u64, u64) {
    cache.0.map_or((0, 0), |session| {
        (
            session.args_hash.load(Ordering::Relaxed),
            session.rename_args_hash.load(Ordering::Relaxed),
        )
    })
}

pub fn null_allowed(cache: CacheRead<'_>) -> bool {
    cache
        .0
        .is_some_and(|session| session.null_allowed.load(Ordering::Relaxed))
}

pub fn mark_fast_relink_committed(cache: CacheCommit<'_>) {
    if let Some(session) = cache.0 {
        session
            .lifecycle
            .store(CacheLifecycle::FastRelinkCommitted as u8, Ordering::Relaxed);
    }
}

pub fn fast_relink_committed(cache: CacheRead<'_>) -> bool {
    cache.0.is_some_and(|session| {
        session.lifecycle.load(Ordering::Relaxed) == CacheLifecycle::FastRelinkCommitted as u8
    })
}

pub fn mark_cache_stale(cache: CacheRecorder<'_>) {
    if let Some(session) = cache.0 {
        session.cache_stale.store(true, Ordering::Relaxed);
    }
}

pub fn cache_stale(cache: CacheRead<'_>) -> bool {
    cache
        .0
        .is_some_and(|session| session.cache_stale.load(Ordering::Relaxed))
}

/// The output's build-id descriptor placement, recorded by the write phase
/// so a patch can recompute a content-hash id in place.
/// The link laid out with --incremental slack; persisted so the patcher
/// knows size drift can be sound, and so rela snapshots are recorded.
pub fn set_incremental(cache: CacheRecorder<'_>, on: bool) {
    if let Some(session) = cache.0 {
        session.incremental.store(on, Ordering::Relaxed);
    }
}

pub fn record_build_id(cache: CacheRecorder<'_>, desc_off: u64, len: u32, kind: u8) {
    if let Some(session) = cache.0 {
        session.build_id_offset.store(desc_off, Ordering::Relaxed);
        session.build_id_len.store(len, Ordering::Relaxed);
        session.build_id_kind.store(kind, Ordering::Relaxed);
    }
}

pub fn build_id_record(cache: CacheRead<'_>) -> (u64, u32, u8) {
    cache.0.map_or((0, 0, 0), |session| {
        (
            session.build_id_offset.load(Ordering::Relaxed),
            session.build_id_len.load(Ordering::Relaxed),
            session.build_id_kind.load(Ordering::Relaxed),
        )
    })
}

/// Output placements of one file's copied sections, recorded by the write
/// phase for the patch path. Ignored for paths without a record (archive
/// members, DSOs).
pub fn record_jobs(
    cache: CacheRecorder<'_>,
    record: Option<CacheRecordId>,
    jobs: Vec<(SectionId, u64, u64)>,
) {
    if let (Some(session), Some(record)) = (cache.0, record) {
        session.update_record(record, |record| record.jobs = jobs);
    }
}

/// The output symtab's file offset and whether a dynsym exists (st_size
/// drift of an EXPORTED symbol must repair its dynsym entry too).
pub fn record_symtab_base(cache: CacheRecorder<'_>, off: u64, has_dynsym: bool) {
    if let Some(session) = cache.0 {
        session.symtab_offset.store(off, Ordering::Relaxed);
        session.has_dynsym.store(has_dynsym, Ordering::Relaxed);
    }
}

pub fn record_dynsym_base(cache: CacheRecorder<'_>, off: u64) {
    if let Some(session) = cache.0 {
        session.dynsym_offset.store(off, Ordering::Relaxed);
    }
}

pub fn output_symbol_tables(cache: CacheRead<'_>) -> (u64, bool, u64) {
    cache.0.map_or((0, false, 0), |session| {
        (
            session.symtab_offset.load(Ordering::Relaxed),
            session.has_dynsym.load(Ordering::Relaxed),
            session.dynsym_offset.load(Ordering::Relaxed),
        )
    })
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
        session.update_record(record, |record| record.dynsym_slots = slots);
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
        session.update_record(record, |record| record.fde_slots = slots);
    }
}

/// (input symbol index -> output symtab entry index) for one file.
pub fn record_symtab_slots(
    cache: CacheRecorder<'_>,
    record: Option<CacheRecordId>,
    slots: Vec<SymbolSlot<SymbolTableId>>,
) {
    if let (Some(session), Some(record)) = (cache.0, record) {
        session.update_record(record, |record| record.sym_slots = slots);
    }
}

/// True when the write phase should spend effort recording patch-support
/// state that only the --incremental patcher consumes.
pub fn incremental_enabled(cache: CacheRead<'_>) -> bool {
    cache
        .0
        .is_some_and(|session| session.incremental.load(Ordering::Relaxed))
}

/// Attach cached gc-precompute data to a pending input record.
/// Returns false for inputs that are intentionally not cacheable.
pub fn set_record_gcpre<'link>(
    cache: CacheRecorder<'link>,
    record: Option<CacheRecordId>,
    parts: GcPreParts<'link>,
) -> bool {
    cache
        .0
        .zip(record)
        .and_then(|(session, record)| {
            session.with_record_mut(record, |record| record.gcpre = Some(parts))
        })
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
        .pending_records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut any_miss = false;
    for (record, section, hit) in entries {
        let Some(record) = record else {
            continue;
        };
        let Some(entry) = pending.entries.get_mut(record.index()) else {
            continue;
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
        .pending_records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(id) = CacheRecordId::from_index(pending.entries.len()) else {
        session.null_allowed.store(false, Ordering::Relaxed);
        session.cache_stale.store(true, Ordering::Relaxed);
        return None;
    };
    pending.entries.push(record);
    Some(id)
}

pub fn direct_inputs<'link>(cache: CacheCommit<'link>) -> Vec<&'link str> {
    cache.0.map_or_else(Vec::new, |session| {
        session
            .direct_inputs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    })
}

/// Owned teardown payload.
pub struct PendingCacheData<'link> {
    pub records: Vec<Record<'link>>,
    pub notes: Vec<Note<'link>>,
    pub misses: Vec<String>,
}

pub fn take_pending_cache_data<'link>(cache: CacheCommit<'link>) -> PendingCacheData<'link> {
    let Some(session) = cache.0 else {
        return PendingCacheData {
            records: Vec::new(),
            notes: Vec::new(),
            misses: Vec::new(),
        };
    };
    let mut pending = session
        .pending_records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let records = std::mem::take(&mut pending.entries);
    drop(pending);
    let notes = std::mem::take(
        &mut *session
            .notes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    let misses = std::mem::take(
        &mut *session
            .misses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    PendingCacheData {
        records,
        notes,
        misses,
    }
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
/// mtime final. Errors are ignored: a failed sync just means the fast
/// path re-arms on the next link.
pub fn sync_output_best_effort(cache: CacheCommit<'_>) {
    if let Some(out) = cache.0.map(CacheSession::output_path)
        && let Ok(file) = std::fs::File::open(out)
    {
        ignore_best_effort_io(file.sync_data());
    }
}
