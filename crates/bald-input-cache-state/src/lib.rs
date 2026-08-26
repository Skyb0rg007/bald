#[cfg(windows)]
use bald_input_name::file_identity;
use bald_input_name::{NH_KEY_WORDS, install_nh_keys, metadata_identity};
use bald_input_types::GsymMeta;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// The gc precompute's per-file tables, all pure functions of the input
/// file (edges are fi-free, FDEs a flat u32 stream). Cached as one blob
/// per entry; served back as slices into the cache mmap.
#[derive(Clone, Copy)]
pub struct GcPreParts {
    pub edges: &'static [u64],
    pub offsets: &'static [u32],
    pub referenced: &'static [u64],
    pub rank: &'static [u32],
    pub pinned: &'static [u32],
    pub fdes: &'static [u32],
}

impl GcPreParts {
    /// Blob layout: 24B header (nsec, nedges, nrefw, npinned, nfdew, pad —
    /// all u32) then edges u64*, referenced u64*, offsets u32[nsec+1],
    /// rank u32[nrefw+1], pinned u32*, fdes u32*. The u64 arrays come
    /// first so an 8-aligned blob keeps them aligned.
    pub fn decode(blob: &'static [u8], want_nsec: usize, want_nrefw: usize) -> Option<Self> {
        if blob.len() < 24 || !(blob.as_ptr() as usize).is_multiple_of(8) {
            return None;
        }
        let nsec = rd_u32(blob, 0) as usize;
        let nedges = rd_u32(blob, 4) as usize;
        let nrefw = rd_u32(blob, 8) as usize;
        let npinned = rd_u32(blob, 12) as usize;
        let nfdew = rd_u32(blob, 16) as usize;
        if nsec != want_nsec || nrefw != want_nrefw {
            return None;
        }
        let mut off = 24usize;
        let mut take = |bytes: usize| -> Option<(usize, usize)> {
            let r = (off, off.checked_add(bytes)?);
            if r.1 > blob.len() {
                return None;
            }
            off = r.1;
            Some(r)
        };
        let e = take(nedges.checked_mul(8)?)?;
        let rf = take(nrefw.checked_mul(8)?)?;
        let o = take((nsec + 1).checked_mul(4)?)?;
        let rk = take((nrefw + 1).checked_mul(4)?)?;
        let pn = take(npinned.checked_mul(4)?)?;
        let fd = take(nfdew.checked_mul(4)?)?;
        Some(GcPreParts {
            edges: bytemuck::cast_slice(&blob[e.0..e.1]),
            referenced: bytemuck::cast_slice(&blob[rf.0..rf.1]),
            offsets: bytemuck::cast_slice(&blob[o.0..o.1]),
            rank: bytemuck::cast_slice(&blob[rk.0..rk.1]),
            pinned: bytemuck::cast_slice(&blob[pn.0..pn.1]),
            fdes: bytemuck::cast_slice(&blob[fd.0..fd.1]),
        })
    }

    pub fn encoded_len(&self) -> usize {
        24 + self.edges.len() * 8
            + self.referenced.len() * 8
            + self.offsets.len() * 4
            + self.rank.len() * 4
            + self.pinned.len() * 4
            + self.fdes.len() * 4
    }

    pub fn encode_into(&self, buf: &mut [u8]) {
        buf[0..4].copy_from_slice(&((self.offsets.len() - 1) as u32).to_le_bytes());
        buf[4..8].copy_from_slice(&(self.edges.len() as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&(self.referenced.len() as u32).to_le_bytes());
        buf[12..16].copy_from_slice(&(self.pinned.len() as u32).to_le_bytes());
        buf[16..20].copy_from_slice(&(self.fdes.len() as u32).to_le_bytes());
        let mut off = 24usize;
        let mut put = |bytes: &[u8], buf: &mut [u8]| {
            buf[off..off + bytes.len()].copy_from_slice(bytes);
            off += bytes.len();
        };
        put(bytemuck::cast_slice(self.edges), buf);
        put(bytemuck::cast_slice(self.referenced), buf);
        put(bytemuck::cast_slice(self.offsets), buf);
        put(bytemuck::cast_slice(self.rank), buf);
        put(bytemuck::cast_slice(self.pinned), buf);
        put(bytemuck::cast_slice(self.fdes), buf);
    }
}

pub const MAGIC: &[u8; 8] = b"BALDHCB\0";
/// v2 header: [0..8] magic, [8..12] entry len, [12..16] GsymMeta size,
/// [16..24] entry count, [24..32] total file len, [32..40] args hash
/// (0 = null path disabled), [40..48] output size, [48..56] output
/// mtime_ns, [56..64] output ino, [64..72] output dev, [72..80] notes
/// blob offset, [80..88] notes blob len, [88..96] build-id descriptor
/// offset in the output, [96..100] its length, [100..101] its kind,
/// [101..102] incremental mode, [102..103] recent fast-relink hint,
/// [104..112] linker identity (see `exe_identity`), [112..120] command
/// identity with direct input paths replaced by positional markers.
pub const HDR_LEN: usize = 120;
pub const HDR_ARGS: usize = 32;
pub const HDR_OUT_SIZE: usize = 40;
pub const HDR_OUT_MTIME: usize = 48;
pub const HDR_OUT_INO: usize = 56;
pub const HDR_OUT_DEV: usize = 64;
pub const HDR_NOTES_OFF: usize = 72;
pub const HDR_NOTES_LEN: usize = 80;
pub const HDR_BID_OFF: usize = 88;
pub const HDR_BID_LEN: usize = 96;
pub const HDR_BID_KIND: usize = 100; // 0 = none, 1 = content hash, 2 = explicit
/// Identity of the bald binary that WROTE this cache.
///
/// The per-file tables here are derived by linker code — fragment shard
/// layouts, `GsymMeta` contents, merge-scan blob geometry. A cache written by
/// a different build can be internally consistent and still be misparsed by
/// this one: bumping `NSH` from 8 to 16 changed the merge-scan blob's stride
/// and made an old cache panic the reader (`range start index 31 out of range
/// for slice of length 0`). Every other validator here checks the INPUTS —
/// size, mtime, content probes — and none of them notice that the *linker*
/// changed.
///
/// The documented guarantee ("corruption at worst forces a full relink") held
/// for damaged bytes, which the tests cover, and not for a structurally
/// different but self-consistent file. This closes that: a cache is only
/// served to the binary that wrote it. Bumping MAGIC by hand would fix one
/// instance; this fixes the class, at the cost of one full relink after every
/// linker rebuild — which is the correct behaviour, since the tables are
/// derived from linker code.
pub const HDR_EXE_ID: usize = 104;
pub const HDR_RENAME_ARGS: usize = 112;
pub const HDR_INCREMENTAL: usize = 101; // layout had --incremental slack
pub const HDR_RECENT_RELINK: usize = 102; // repeated-warm routing hint
/// The NH key material sits right after the header: the cached confirm
/// hashes are functions of these keys, so a warm run installs them before
/// hashing anything (see `install_nh_keys` for the trust argument).
pub const KEYS_LEN: usize = NH_KEY_WORDS * 8;
pub const ENTRY_LEN: usize = 152;

/// Identity of a whole regular input file, as the load path saw it.
#[derive(Clone, Copy)]
pub struct Key {
    pub path: &'static str,
    pub mtime_ns: u64,
}

pub struct EntryView {
    pub size: u64,
    pub mtime_ns: u64,
    pub nsyms: u32,
    pub first_global: u32,
    pub strtab_len: u64,
    pub symtab_hash: u64,
    pub meta: &'static [GsymMeta],
    pub sig: &'static [GsymMeta],
    pub seclens: &'static [u32],
    pub gcpre: &'static [u8],
    pub mergescan: &'static [u8],
    /// Patch-support blob (see `encode_patch_blob`); empty when absent.
    pub patch: &'static [u8],
    /// Absolute file offset of this entry's fixed record, for in-place
    /// mtime repair after a successful patch.
    pub entry_off: usize,
    /// Absolute cache-file path field, rewritten after a content-proven
    /// same-length positional rename.
    pub path_off: usize,
    pub path_len: usize,
    /// Set when this entry passed all validators during THIS run's parse;
    /// gates the gc-precompute and merge-scan blobs, consumed after parse.
    pub validated: AtomicBool,
}

pub struct Loaded {
    pub index: rustc_hash::FxHashMap<&'static [u8], EntryView>,
    /// Null-link header state from the previous link (see module docs).
    pub args_hash: u64,
    pub rename_args_hash: u64,
    pub out_size: u64,
    pub out_mtime_ns: u64,
    pub out_ino: u64,
    pub out_dev: u64,
    pub notes: &'static [u8],
    /// Absolute file offset of `notes`, for in-place field repairs.
    pub notes_off: usize,
    /// Base address of the cache mapping, for slice -> file-offset math.
    pub base: usize,
    pub bid_off: u64,
    pub bid_len: u32,
    pub bid_kind: u8,
    pub incremental: bool,
    pub recent_relink: bool,
}

pub struct Record {
    pub path: &'static str,
    pub size: u64,
    pub mtime_ns: u64,
    pub nsyms: u32,
    pub first_global: u32,
    pub strtab_len: u64,
    pub symtab_hash: u64,
    pub meta: &'static [GsymMeta],
    pub sig: &'static [GsymMeta],
    pub seclens: &'static [u32],
    pub gcpre: Option<GcPreParts>,
    pub mergescan: Vec<MergeScanSec>,
    /// The file's mapped bytes, for the teardown child's fingerprinting.
    pub data: &'static [u8],
    /// Output placements of this file's copied sections, recorded by the
    /// write phase: (shndx, out_off, size).
    pub jobs: Vec<(u32, u64, u64)>,
    /// (input symbol index, output symtab entry index), recorded by the
    /// write phase for the st_size drift repair.
    pub sym_slots: Vec<(u32, u32)>,
    /// (FDE's section-relative input offset, absolute output offset of its
    /// pc_range field), recorded by the eh_frame writer.
    pub fde_slots: Vec<(u32, u64)>,
    /// (input symbol index, output dynsym entry index), recorded by the
    /// dynamic writer for exported-symbol st_size repair.
    pub dynsym_slots: Vec<(u32, u32)>,
}

/// One merge section's scan result, recorded for the cache rewrite. The
/// byte slices are Pod casts of the arena (or cache-mmap) tables.
#[derive(Clone, Copy)]
pub struct MergeScanSec {
    pub shndx: u32,
    pub nfrags: u32,
    pub offsets: &'static [u8],
    pub frags: &'static [u8],
}

/// Immutable cache context installed atomically at the beginning of a link.
/// Keeping paths and the loaded mapping in one value makes a partially
/// initialized cache state unrepresentable.
pub struct CacheSession {
    cache_path: PathBuf,
    output_path: PathBuf,
    loaded: Option<Loaded>,
    records: Mutex<Vec<Record>>,
    record_idx: Mutex<rustc_hash::FxHashMap<&'static str, usize>>,
    notes: Mutex<Vec<Note>>,
    /// Library-search probes that found nothing. A file appearing at one of
    /// these paths re-routes `-l` resolution, so null relinks recheck them.
    misses: Mutex<Vec<String>>,
    args_hash: AtomicU64,
    rename_args_hash: AtomicU64,
    direct_inputs: OnceLock<Vec<&'static str>>,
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
    lookup_hits: AtomicU64,
    lookup_misses: AtomicU64,
}

impl CacheSession {
    fn new(
        cache_path: PathBuf,
        output_path: PathBuf,
        loaded: Option<Loaded>,
        args_hash: u64,
        rename_args_hash: u64,
    ) -> Self {
        Self {
            cache_path,
            output_path,
            loaded,
            records: Mutex::new(Vec::new()),
            record_idx: Mutex::new(rustc_hash::FxHashMap::default()),
            notes: Mutex::new(Vec::new()),
            misses: Mutex::new(Vec::new()),
            args_hash: AtomicU64::new(args_hash),
            rename_args_hash: AtomicU64::new(rename_args_hash),
            direct_inputs: OnceLock::new(),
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
            lookup_hits: AtomicU64::new(0),
            lookup_misses: AtomicU64::new(0),
        }
    }

    pub fn cache_path(&self) -> &std::path::Path {
        &self.cache_path
    }

    pub fn output_path(&self) -> &std::path::Path {
        &self.output_path
    }

    pub fn loaded(&self) -> Option<&Loaded> {
        self.loaded.as_ref()
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CacheLifecycle {
    Recording,
    FastRelinkCommitted,
}

static SESSION: OnceLock<CacheSession> = OnceLock::new();
/// Identity of the running bald binary: size and mtime of /proc/self/exe,
/// mixed. The same stat-based standard the cache already applies to input
/// files. 0 when unavailable, which simply never matches a stored id.
pub fn exe_identity() -> u64 {
    static ID: OnceLock<u64> = OnceLock::new();
    *ID.get_or_init(|| {
        // `current_exe`, not /proc/self/exe: there is no /proc on macOS, so
        // the metadata call failed there and this returned 0 for every build.
        // A stored 0 then matched the running 0 and the guard passed, which
        // made the whole check inert on exactly the platform where it was
        // needed — a rebuilt linker kept being handed the previous binary's
        // cache, so source changes appeared to have no effect.
        let Ok(exe) = std::env::current_exe() else {
            return 0;
        };
        let Ok(file) = std::fs::File::open(exe) else {
            return 0;
        };
        let Ok(m) = file.metadata() else {
            return 0;
        };
        let mut h = 0xCBF2_9CE4_8422_2325u64;
        #[cfg(unix)]
        let identity = metadata_identity(&m);
        #[cfg(windows)]
        let Some(identity) = file_identity(&file, &m) else {
            return 0;
        };
        let (size, mtime_ns, ino, dev) = identity;
        for v in [size, mtime_ns, ino, dev] {
            h = (h ^ v).wrapping_mul(0x0000_0100_0000_01B3);
        }
        h | 1
    })
}

/// Every file this link opened as input: path, size, mtime_ns, and the
/// mapped bytes (so persist — in the teardown child, off every critical
/// path — can record a content hash; see the null link's mtime-tolerant
/// re-verification). Order is nondeterministic (parallel expansion) and
/// deduplicated at persist.
pub struct Note {
    pub path: String,
    pub size: u64,
    pub mtime_ns: u64,
    pub data: &'static [u8],
}
pub fn note_input(path: &str, data: &'static [u8], mtime_ns: u64) {
    if let Some(session) = session() {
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

pub fn note_miss(path: &std::path::Path) {
    if let Some(session) = session() {
        session
            .misses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(path.to_string_lossy().into_owned());
    }
}

pub fn set_direct_inputs(inputs: Vec<&'static str>) {
    if let Some(session) = session() {
        let _ = session.direct_inputs.set(inputs);
    }
}

/// Whether the successful full-link teardown is about to rewrite the cache
/// and therefore needs the positional-input manifest. Keeping this lazy
/// avoids allocating and filling a second many-object vector on every strict
/// null link.
pub fn needs_direct_inputs() -> bool {
    let Some(session) = session() else {
        return false;
    };
    if fast_relink_committed() {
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

pub fn veto_null() {
    if let Some(session) = session() {
        session.null_allowed.store(false, Ordering::Relaxed);
    }
}

pub fn args_identity() -> (u64, u64) {
    session().map_or((0, 0), |session| {
        (
            session.args_hash.load(Ordering::Relaxed),
            session.rename_args_hash.load(Ordering::Relaxed),
        )
    })
}

pub fn null_allowed() -> bool {
    session().is_some_and(|session| session.null_allowed.load(Ordering::Relaxed))
}

pub fn mark_fast_relink_committed() {
    if let Some(session) = session() {
        session
            .lifecycle
            .store(CacheLifecycle::FastRelinkCommitted as u8, Ordering::Relaxed);
    }
}

pub fn fast_relink_committed() -> bool {
    session().is_some_and(|session| {
        session.lifecycle.load(Ordering::Relaxed) == CacheLifecycle::FastRelinkCommitted as u8
    })
}

pub fn mark_cache_stale() {
    if let Some(session) = session() {
        session.cache_stale.store(true, Ordering::Relaxed);
    }
}

pub fn cache_stale() -> bool {
    session().is_some_and(|session| session.cache_stale.load(Ordering::Relaxed))
}

/// The output's build-id descriptor placement, recorded by the write phase
/// so a patch can recompute a content-hash id in place.
/// The link laid out with --incremental slack; persisted so the patcher
/// knows size drift can be sound, and so rela snapshots are recorded.
pub fn set_incremental(on: bool) {
    if let Some(session) = session() {
        session.incremental.store(on, Ordering::Relaxed);
    }
}

pub fn record_build_id(desc_off: u64, len: u32, kind: u8) {
    if let Some(session) = session() {
        session.build_id_offset.store(desc_off, Ordering::Relaxed);
        session.build_id_len.store(len, Ordering::Relaxed);
        session.build_id_kind.store(kind, Ordering::Relaxed);
    }
}

pub fn build_id_record() -> (u64, u32, u8) {
    session().map_or((0, 0, 0), |session| {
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
pub fn record_jobs(path: &str, jobs: Vec<(u32, u64, u64)>) {
    let Some(session) = session() else { return };
    let idx = match session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
    {
        Some(&i) => i,
        None => return,
    };
    session
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())[idx]
        .jobs = jobs;
}

/// The output symtab's file offset and whether a dynsym exists (st_size
/// drift of an EXPORTED symbol must repair its dynsym entry too).
pub fn record_symtab_base(off: u64, has_dynsym: bool) {
    if let Some(session) = session() {
        session.symtab_offset.store(off, Ordering::Relaxed);
        session.has_dynsym.store(has_dynsym, Ordering::Relaxed);
    }
}

pub fn record_dynsym_base(off: u64) {
    if let Some(session) = session() {
        session.dynsym_offset.store(off, Ordering::Relaxed);
    }
}

pub fn output_symbol_tables() -> (u64, bool, u64) {
    session().map_or((0, false, 0), |session| {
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
pub fn record_dynsym_slots(path: &str, slots: Vec<(u32, u32)>) {
    let Some(session) = session() else { return };
    let idx = match session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
    {
        Some(&i) => i,
        None => return,
    };
    session
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())[idx]
        .dynsym_slots = slots;
}

/// (FDE input offset -> output file offset of the emitted record) for one
/// file's .eh_frame contributions.
pub fn record_fde_slots(path: &str, slots: Vec<(u32, u64)>) {
    let Some(session) = session() else { return };
    let idx = match session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
    {
        Some(&i) => i,
        None => return,
    };
    session
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())[idx]
        .fde_slots = slots;
}

/// (input symbol index -> output symtab entry index) for one file.
pub fn record_symtab_slots(path: &str, slots: Vec<(u32, u32)>) {
    let Some(session) = session() else { return };
    let idx = match session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
    {
        Some(&i) => i,
        None => return,
    };
    session
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())[idx]
        .sym_slots = slots;
}

/// True when the write phase should spend effort recording patch-support
/// state that only the --incremental patcher consumes.
pub fn incremental_recording() -> bool {
    session().is_some_and(|session| session.incremental.load(Ordering::Relaxed))
}

pub fn incremental_enabled() -> bool {
    session().is_some_and(|session| session.incremental.load(Ordering::Relaxed))
}

pub fn loaded_cache() -> Option<&'static Loaded> {
    session().and_then(CacheSession::loaded)
}

/// Attach cached gc-precompute data to a pending input record.
/// Returns false for inputs that are intentionally not cacheable.
pub fn set_record_gcpre(path: &str, parts: GcPreParts) -> bool {
    let Some(session) = session() else {
        return false;
    };
    let Some(&index) = session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
    else {
        return false;
    };
    session
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())[index]
        .gcpre = Some(parts);
    true
}

/// Attach one pass's merge scans while taking each pending-record lock once.
/// Returns whether at least one cacheable record missed.
pub fn append_record_merge_scans<'a>(
    entries: impl Iterator<Item = (&'a str, MergeScanSec, bool)>,
) -> bool {
    let Some(session) = session() else {
        return false;
    };
    let index = session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut records = session
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut any_miss = false;
    for (path, section, hit) in entries {
        let Some(&record_index) = index.get(path) else {
            continue;
        };
        any_miss |= !hit;
        records[record_index].mergescan.push(section);
    }
    any_miss
}

/// Add a parsed input to the set written by the teardown child.
pub fn push_record(record: Record) {
    let Some(session) = session() else { return };
    let path = record.path;
    let mut records = session
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    records.push(record);
    let index = records.len() - 1;
    drop(records);
    session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(path, index);
}

pub fn direct_inputs() -> &'static [&'static str] {
    session()
        .and_then(|session| session.direct_inputs.get())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Owned teardown payload. Taking it also clears the path index so no stale
/// record address survives a persist transition.
pub struct PendingCacheData {
    pub records: Vec<Record>,
    pub notes: Vec<Note>,
    pub misses: Vec<String>,
}

pub fn take_pending_cache_data() -> PendingCacheData {
    let Some(session) = session() else {
        return PendingCacheData {
            records: Vec::new(),
            notes: Vec::new(),
            misses: Vec::new(),
        };
    };
    let records = std::mem::take(
        &mut *session
            .records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    session
        .record_idx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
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

pub fn enabled() -> bool {
    session().is_some()
}

pub fn session() -> Option<&'static CacheSession> {
    SESSION.get()
}

/// Resolve the cache location for this link and load any existing cache.
/// Call once, before input expansion. Never fails: a missing, torn, or
/// mismatched cache file reads as absent.
pub fn init_for_output(output: &std::path::Path, args_hash: u64, rename_args_hash: u64) {
    let path = match bald_env::cache() {
        bald_env::CacheMode::Disabled => return,
        bald_env::CacheMode::Path(path) => path.clone(),
        bald_env::CacheMode::Default => {
            let mut s = output.as_os_str().to_owned();
            s.push(".bald-cache");
            PathBuf::from(s)
        }
    };
    let loaded = load(&path);
    // Zero is the disabled sentinel in the on-disk format. Preserve real
    // hashes that happen to land there by nudging them during the one setup
    // transition rather than relying on later setter ordering.
    let args_hash = if args_hash == 0 { 1 } else { args_hash };
    let rename_args_hash = if rename_args_hash == 0 {
        1
    } else {
        rename_args_hash
    };
    let _ = SESSION.set(CacheSession::new(
        path,
        output.to_path_buf(),
        loaded,
        args_hash,
        rename_args_hash,
    ));
}

pub fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
pub fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

pub fn load(path: &std::path::Path) -> Option<Loaded> {
    let file = std::fs::File::open(path).ok()?;
    // SAFETY: standard mmap caveat; a concurrently rewritten cache is
    // replaced by rename, so an open mapping stays consistent.
    let mmap = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let data: &'static [u8] = Box::leak(Box::new(mmap));
    if data.len() < HDR_LEN || &data[..8] != MAGIC {
        return None;
    }
    if rd_u32(data, 8) as usize != ENTRY_LEN
        || rd_u32(data, 12) as usize != size_of::<GsymMeta>()
        || rd_u64(data, 24) as usize != data.len()
        || data.len() < HDR_LEN + KEYS_LEN
        // Written by a different bald: its tables may have a different shape.
        // 0 means the identity could not be determined; treat that as a
        // mismatch rather than a wildcard, so an unidentifiable linker forces
        // a full relink instead of trusting whatever is on disk.
        || exe_identity() == 0
        || rd_u64(data, HDR_EXE_ID) != exe_identity()
    {
        return None;
    }
    // Install the cache's NH keys before any name is hashed; if keys were
    // somehow fixed already (they cannot be at init time), the cached
    // confirm values would be for the wrong keys — drop the cache.
    let mut keys = [0u64; NH_KEY_WORDS];
    for (i, k) in keys.iter_mut().enumerate() {
        *k = rd_u64(data, HDR_LEN + i * 8);
    }
    if !install_nh_keys(&keys) {
        return None;
    }
    let count = rd_u64(data, 16) as usize;
    let entries_end = (HDR_LEN + KEYS_LEN).checked_add(count.checked_mul(ENTRY_LEN)?)?;
    if entries_end > data.len() {
        return None;
    }
    let notes_off = rd_u64(data, HDR_NOTES_OFF) as usize;
    let notes_len = rd_u64(data, HDR_NOTES_LEN) as usize;
    let notes: &'static [u8] = if notes_len > 0
        && notes_off
            .checked_add(notes_len)
            .is_some_and(|end| end <= data.len())
    {
        &data[notes_off..notes_off + notes_len]
    } else {
        &[]
    };
    let mut index = rustc_hash::FxHashMap::default();
    index.reserve(count);
    for i in 0..count {
        let e = HDR_LEN + KEYS_LEN + i * ENTRY_LEN;
        let path_off = rd_u64(data, e) as usize;
        let path_len = rd_u32(data, e + 8) as usize;
        let meta_off = rd_u64(data, e + 48) as usize;
        let meta_count = rd_u32(data, e + 64) as usize;
        let meta_len = meta_count.checked_mul(size_of::<GsymMeta>())?;
        let sig_off = rd_u64(data, e + 72) as usize;
        let sig_count = rd_u32(data, e + 80) as usize;
        let sig_len = sig_count.checked_mul(size_of::<GsymMeta>())?;
        let sl_off = rd_u64(data, e + 88) as usize;
        let sl_count = rd_u32(data, e + 96) as usize;
        let sl_len = sl_count.checked_mul(size_of::<u32>())?;
        let gp_off = rd_u64(data, e + 104) as usize;
        let gp_len = rd_u32(data, e + 112) as usize;
        let ms_off = rd_u64(data, e + 120) as usize;
        let ms_len = rd_u32(data, e + 128) as usize;
        let pb_off = rd_u64(data, e + 136) as usize;
        let pb_len = rd_u32(data, e + 144) as usize;
        if path_off.checked_add(path_len)? > data.len()
            || !meta_off.is_multiple_of(align_of::<GsymMeta>())
            || meta_off.checked_add(meta_len)? > data.len()
            || !sig_off.is_multiple_of(align_of::<GsymMeta>())
            || sig_off.checked_add(sig_len)? > data.len()
            || !sl_off.is_multiple_of(align_of::<u32>())
            || sl_off.checked_add(sl_len)? > data.len()
            || !gp_off.is_multiple_of(8)
            || gp_off.checked_add(gp_len)? > data.len()
            || !ms_off.is_multiple_of(8)
            || ms_off.checked_add(ms_len)? > data.len()
            || !pb_off.is_multiple_of(8)
            || pb_off.checked_add(pb_len)? > data.len()
        {
            return None;
        }
        let meta: &'static [GsymMeta] = bytemuck::cast_slice(&data[meta_off..meta_off + meta_len]);
        let sig: &'static [GsymMeta] = bytemuck::cast_slice(&data[sig_off..sig_off + sig_len]);
        let seclens: &'static [u32] = bytemuck::cast_slice(&data[sl_off..sl_off + sl_len]);
        let gcpre: &'static [u8] = &data[gp_off..gp_off + gp_len];
        let mergescan: &'static [u8] = &data[ms_off..ms_off + ms_len];
        let patch: &'static [u8] = &data[pb_off..pb_off + pb_len];
        index.insert(
            &data[path_off..path_off + path_len],
            EntryView {
                size: rd_u64(data, e + 16),
                mtime_ns: rd_u64(data, e + 24),
                nsyms: rd_u32(data, e + 32),
                first_global: rd_u32(data, e + 36),
                strtab_len: rd_u64(data, e + 40),
                symtab_hash: rd_u64(data, e + 56),
                meta,
                sig,
                seclens,
                gcpre,
                mergescan,
                patch,
                entry_off: e,
                path_off,
                path_len,
                validated: AtomicBool::new(false),
            },
        );
    }
    Some(Loaded {
        index,
        args_hash: rd_u64(data, HDR_ARGS),
        rename_args_hash: rd_u64(data, HDR_RENAME_ARGS),
        out_size: rd_u64(data, HDR_OUT_SIZE),
        out_mtime_ns: rd_u64(data, HDR_OUT_MTIME),
        out_ino: rd_u64(data, HDR_OUT_INO),
        out_dev: rd_u64(data, HDR_OUT_DEV),
        notes,
        notes_off,
        base: data.as_ptr() as usize,
        bid_off: rd_u64(data, HDR_BID_OFF),
        bid_len: rd_u32(data, HDR_BID_LEN),
        bid_kind: data[HDR_BID_KIND],
        incremental: data[HDR_INCREMENTAL] != 0,
        recent_relink: data[HDR_RECENT_RELINK] != 0,
    })
}

pub type StatIdentity = (u64, u64, u64, u64);

pub fn stat_id(md: &std::fs::Metadata) -> StatIdentity {
    metadata_identity(md)
}

pub fn stat_file(file: &std::fs::File) -> Option<StatIdentity> {
    let metadata = file.metadata().ok()?;
    #[cfg(unix)]
    {
        Some(stat_id(&metadata))
    }
    #[cfg(windows)]
    {
        file_identity(file, &metadata)
    }
}

pub fn stat_path(path: &std::path::Path) -> Option<(std::fs::Metadata, StatIdentity)> {
    #[cfg(unix)]
    {
        let metadata = std::fs::metadata(path).ok()?;
        let identity = stat_id(&metadata);
        Some((metadata, identity))
    }
    #[cfg(windows)]
    {
        let file = std::fs::File::open(path).ok()?;
        let metadata = file.metadata().ok()?;
        let identity = file_identity(&file, &metadata)?;
        Some((metadata, identity))
    }
}

#[inline]
pub fn write_at(file: &std::fs::File, bytes: &[u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_at(bytes, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_write(bytes, offset)
    }
}

#[cfg(unix)]
pub fn touch_modified(path: &std::path::Path) {
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
    ];
    unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
}

#[cfg(windows)]
pub fn touch_modified(path: &std::path::Path) {
    let Ok(file) = std::fs::OpenOptions::new().write(true).open(path) else {
        return;
    };
    let times = std::fs::FileTimes::new().set_modified(std::time::SystemTime::now());
    let _ = file.set_times(times);
}

/// Read one large-batch patch candidate while proving that the opened file did
/// not change under us. The verified mtime can then be committed directly;
/// re-statting every patched path after the parallel proof would serialize the
/// batch again and could accidentally record a replacement we never read.
#[inline(never)]
pub fn read_stable_patch_candidate(
    path: &str,
    before: StatIdentity,
    max_bytes: u64,
) -> Option<(Vec<u8>, u64)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    if before.0 > max_bytes {
        return None;
    }
    let expected = usize::try_from(before.0).ok()?;
    let mut data = Vec::with_capacity(expected);
    file.by_ref().take(before.0).read_to_end(&mut data).ok()?;
    if data.len() != expected {
        return None;
    }
    let mut extra = [0u8; 1];
    if file.read(&mut extra).ok()? != 0 {
        return None;
    }
    let after = stat_file(&file)?;
    if before != after {
        return None;
    }
    Some((data, after.1))
}

pub fn record_lookup_hit() {
    if let Some(session) = session() {
        session.lookup_hits.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn record_lookup_miss() {
    if let Some(session) = session() {
        session.lookup_misses.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn lookup_counts() -> (u64, u64) {
    session().map_or((0, 0), |session| {
        (
            session.lookup_hits.load(Ordering::Relaxed),
            session.lookup_misses.load(Ordering::Relaxed),
        )
    })
}

pub fn set_recent_fast_relink(value: bool) {
    let Some(path) = session().map(CacheSession::cache_path) else {
        return;
    };
    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
        let _ = write_at(&f, &[value as u8], HDR_RECENT_RELINK as u64);
    }
}

/// Force the output's dirty pages to disk BEFORE recording its stat.
/// mmap-dirtied pages update the file's mtime again at kernel WRITEBACK
/// time — up to dirty_expire (~30 s) after the link — so a stat taken
/// before writeback silently expires and every later null check would
/// fall back to a full link. Syncing first (in the teardown child for
/// full links, on the short patch path for patches) makes the recorded
/// mtime final. Errors are ignored: a failed sync just means the fast
/// path re-arms on the next link.
pub fn sync_output() {
    if let Some(out) = session().map(CacheSession::output_path)
        && let Ok(f) = std::fs::File::open(out)
    {
        let _ = f.sync_data();
    }
}

#[cfg(test)]
mod stable_read_tests {
    use super::{read_stable_patch_candidate, stat_file};

    #[test]
    fn patch_candidate_read_rejects_a_replaced_file() {
        let stem = format!(
            "bald-stable-patch-read-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        );
        let path = std::env::temp_dir().join(&stem);
        let replacement = std::env::temp_dir().join(format!("{stem}-replacement"));
        std::fs::write(&path, b"old").unwrap();
        let before = stat_file(&std::fs::File::open(&path).unwrap()).unwrap();
        let (data, mtime) = read_stable_patch_candidate(path.to_str().unwrap(), before, 3).unwrap();
        assert_eq!(data, b"old");
        assert_eq!(mtime, before.1);

        // Same path and length, different inode: the stat sweep's proof no
        // longer describes the descriptor that would be read.
        std::fs::write(&replacement, b"new").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert!(read_stable_patch_candidate(path.to_str().unwrap(), before, 3).is_none());
        let _ = std::fs::remove_file(path);
    }
}
