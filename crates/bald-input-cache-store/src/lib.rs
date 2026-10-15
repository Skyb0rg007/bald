use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use bald_cache_gc_codec::{GcPreEncodePlan, GcPreParts};
use bald_input_cache_fingerprint::{PatchBlobInputs, PatchBlobPlan, decode_patch_blob};
use bald_input_cache_format::{
    CacheEntryRecord, CacheHeader, CacheOutputIdentity, Key, MergeScanSec, OUTPUT_DIGEST_LEN,
};
use bald_input_cache_io::output_digest::{confirm, seal, take};
use bald_input_cache_io::{
    mtime_moves_at_writeback, mtime_moves_at_writeback_at, open_loaded_cache, stat_path,
    touch_modified, write_at,
};
use bald_input_cache_notes::{CacheNoteRecord, cache_notes_encoded_len, encode_cache_notes};
use bald_input_cache_state::{
    CacheCommit, CacheRead, CacheRecorder, FinalizedCache, PendingCacheData, Record,
    append_record_merge_scans, args_identity, cache_stale, fast_relink_committed,
    incremental_enabled, mark_cache_stale, null_allowed, output_digests, push_record,
    record_settled_output, recorded_build_id, set_recent_fast_relink_best_effort, set_record_gcpre,
    settled_output,
};
use bald_input_fingerprint::{UNKNOWN_CONTENT_HASH, eh_records, fingerprint_for_cache, probe_hash};
use bald_input_name::{NoteTime, note_time};
use bald_input_types::{CacheRecordId, GsymMeta, SectionNameLength};

struct CacheLayout(usize);

impl CacheLayout {
    fn new(offset: usize) -> Self {
        Self(offset)
    }

    fn position(&self) -> usize {
        self.0
    }

    fn take(&mut self, len: usize) -> std::io::Result<usize> {
        let start = self.0;
        self.0 = start
            .checked_add(len)
            .ok_or_else(|| std::io::Error::other("cache layout size overflow"))?;
        Ok(start)
    }

    fn align(&mut self, alignment: usize) -> std::io::Result<()> {
        debug_assert!(alignment.is_power_of_two());
        let mask = alignment - 1;
        self.0 = self
            .0
            .checked_add(mask)
            .ok_or_else(|| std::io::Error::other("cache layout alignment overflow"))?
            & !mask;
        Ok(())
    }
}

fn cache_range_mut(data: &mut [u8], offset: usize, len: usize) -> std::io::Result<&mut [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| std::io::Error::other("cache write range overflow"))?;
    data.get_mut(offset..end)
        .ok_or_else(|| std::io::Error::other("cache write range exceeds planned buffer"))
}

/// Settle a full link's output and note its identity while the build system
/// still waits on the link. Once released, the build may rewrite the output
/// in place (patchelf, strip): teardown must then record the output this
/// link wrote, which the next link will see has changed, not the rewrite.
/// Filesystems whose mtime moves at writeback settle in teardown, after the
/// sync they need; if `releasing` frees the build first, teardown holds the
/// output to the digest taken here (see `output_digest::confirm`).
pub fn settle_output_before_release(cache: CacheCommit<'_>, releasing: bool) {
    if fast_relink_committed(cache.read()) {
        return;
    }
    let Some(out) = cache.output_path() else {
        return;
    };
    if mtime_moves_at_writeback_at(out) {
        if releasing && let Some(digests) = output_digests(cache.read()) {
            digests.release(take(out, build_id_at(cache), Some(digests)));
        }
    } else if touch_modified(out).is_ok()
        && let Some((md, identity)) = stat_path(out)
        && md.is_file()
    {
        let identity = sealed(cache, out, CacheOutputIdentity::of(&md, identity));
        record_settled_output(cache, identity);
    }
}

/// `identity` with the digest a coarse filesystem's times need (see
/// `output_digest::seal`): this link's content-hash build ID, if it wrote
/// one of the digest's length, or else the digest of the bytes it wrote, or
/// a hash of the output. Taken where the identity settles, or the digest
/// taken at an earlier release if it holds.
fn sealed(
    cache: CacheCommit<'_>,
    out: &Path,
    identity: CacheOutputIdentity,
) -> CacheOutputIdentity {
    let digests = output_digests(cache.read());
    match digests.and_then(|digests| digests.released()) {
        Some(released) => confirm(identity, out, released),
        None => seal(identity, out, build_id_at(cache), digests),
    }
}

/// Where this link wrote a content-hash build ID of the digest's length.
fn build_id_at(cache: CacheCommit<'_>) -> Option<u64> {
    recorded_build_id(cache.read())
        .filter(|id| id.wire_kind() == 1 && id.descriptor_len() as usize == OUTPUT_DIGEST_LEN)
        .map(|id| id.descriptor_offset())
}

/// Make the output's mtime final BEFORE recording its stat. Where the
/// server stamps mtime when data arrives (network and FUSE filesystems),
/// mmap-dirtied pages move it again at WRITEBACK, up to dirty_expire
/// (~30 s) after the link, which would silently expire the recorded stat;
/// there the dirty pages are synced first. Local filesystems stamp mtime at
/// the write fault, and syncing a multi-GB output there cost seconds per
/// link for nothing. Then give it a precise timestamp: the kernel's coarse
/// write timestamp can otherwise survive a subsequent write within the same
/// tick. Errors are ignored: a moved mtime just means the fast path re-arms
/// on the next link.
pub fn settle_output_best_effort(cache: CacheCommit<'_>) {
    if settled_output(cache.read()).is_some() {
        return;
    }
    if let Some(out) = cache.output_path()
        && let Ok(file) = std::fs::File::open(out)
    {
        if mtime_moves_at_writeback(&file) {
            let _ = file.sync_data();
        }
        let _ = touch_modified(out);
    }
}

/// The output identity to record: the one settled before release, or else
/// the output's identity after settling it now, which later callers reuse
/// rather than settle (and so move) the output again.
fn output_identity(cache: CacheCommit<'_>, out: &Path) -> Option<CacheOutputIdentity> {
    settled_output(cache.read()).or_else(|| {
        settle_output_best_effort(cache);
        let identity = stat_path(out)
            .filter(|(md, _)| md.is_file())
            .map(|(md, identity)| sealed(cache, out, CacheOutputIdentity::of(&md, identity)))?;
        record_settled_output(cache, identity);
        Some(identity)
    })
}

/// Record the freshly written output's identity in the cache header. Runs
/// in the teardown child after every successful full link; when persistence
/// is about to rewrite the whole cache this is redundant but harmless.
pub fn finalize_output_best_effort(cache: CacheCommit<'_>) {
    if fast_relink_committed(cache.read()) {
        return;
    }
    let (Some(cache_path), Some(out)) = (cache.cache_path(), cache.output_path()) else {
        return;
    };
    // A cache this link renamed into place already holds the identity; don't
    // settle (touch) the output again for nothing then.
    let Some(file) = cache
        .read()
        .loaded()
        .and_then(|loaded| open_loaded_cache(cache_path, loaded.file))
    else {
        return;
    };
    if let Some(identity) = output_identity(cache, out) {
        let patch = CacheHeader::output_identity_patch(identity);
        let _ = write_at(&file, patch.bytes(), patch.offset() as u64);
    }
}

#[derive(Clone, Copy)]
pub struct CachedParseTables<'link> {
    pub globals: &'link [GsymMeta],
    pub comdat_signatures: &'link [GsymMeta],
    pub section_name_lengths: &'link [SectionNameLength],
}

pub fn lookup<'link>(
    cache: CacheRead<'link>,
    key: Key<'link>,
    size: u64,
    nsyms: u32,
    first_global: u32,
    // The string table's length, and the global symbols' `st_name`s.
    (strtab_len, st_names): (u64, impl Iterator<Item = u32>),
    symtab_hash: u64,
) -> Option<CachedParseTables<'link>> {
    let loaded = cache.loaded()?;
    let e = loaded.index.get(key.path.as_bytes())?;
    (e.size == size
        && e.mtime_ns == key.mtime_ns
        // Size and mtime survive `cp -p`, `rsync -a` and `tar x` over an
        // edited file; the stamp (inode and ctime) does not. The tables are
        // derived from bytes the probe below does not cover (string table,
        // relocations, merge sections), so a moved stamp is a miss.
        && e.stamp == key.stamp
        && e.nsyms == nsyms
        && e.first_global == first_global
        && e.strtab_len == strtab_len
        && e.symtab_hash == symtab_hash
        && e.meta.len() == (nsyms - first_global) as usize
        && names_in_bounds(e.meta, st_names, strtab_len as usize)
        // Last: hashing the tables is the one validator that costs.
        && e.tables_intact(loaded.keys))
    .then(|| {
        e.validated.store(true, Ordering::Release);
        CachedParseTables {
            globals: e.meta,
            comdat_signatures: e.sig,
            section_name_lengths: e.seclens,
        }
    })
}

/// Whether every cached name length stays inside the string table, as the
/// symbol-table walks that slice names by them without a check assume.
fn names_in_bounds(
    globals: &[GsymMeta],
    st_names: impl Iterator<Item = u32>,
    strtab_len: usize,
) -> bool {
    globals.iter().zip(st_names).all(|(meta, st_name)| {
        meta.len == 0 || (st_name as usize).saturating_add(meta.len as usize) < strtab_len
    })
}

/// The gc-precompute blob for a file that passed every validator during
/// THIS run's parse. The Acquire pairing with lookup's Release makes the
/// blob visible only after the validation that justifies it.
pub fn gcpre<'link>(cache: CacheRead<'link>, path: &str) -> Option<&'link [u8]> {
    let loaded = cache.loaded()?;
    let e = loaded.index.get(path.as_bytes())?;
    (e.validated.load(Ordering::Acquire) && !e.gcpre.is_empty()).then_some(e.gcpre)
}

/// Attach a file's gc-precompute tables to its pending cache record. A
/// miss (freshly computed tables the cache didn't hold) marks the cache
/// stale so the teardown child rewrites it.
pub fn record_gcpre<'link>(
    cache: CacheRecorder<'link>,
    record: Option<CacheRecordId>,
    parts: GcPreParts<'link>,
    hit: bool,
) {
    if !cache.is_enabled() {
        return;
    }
    if !set_record_gcpre(cache, record, parts) {
        // Not a cacheable file (archive member, DSO): no record, and no
        // staleness signal — a miss here recurs every link by design.
        return;
    }
    if !hit {
        mark_cache_stale(cache);
    }
}

/// The merge-fragment scan blob for a file that passed every validator
/// during THIS run's parse (same gate as the gc tables).
pub fn mergescan<'link>(cache: CacheRead<'link>, path: &str) -> Option<&'link [u8]> {
    let loaded = cache.loaded()?;
    let e = loaded.index.get(path.as_bytes())?;
    (e.validated.load(Ordering::Acquire) && !e.mergescan.is_empty()).then_some(e.mergescan)
}

/// Attach a whole pass's merge-section scan tables to their files' pending
/// records under one lock acquisition, rather than contending per section
/// from every scan worker. Recording after the parallel pass also makes each
/// file's section order deterministic.
pub fn record_mergescan_batch<'link>(
    cache: CacheRecorder<'link>,
    entries: impl Iterator<Item = (Option<CacheRecordId>, MergeScanSec<'link>, bool)>,
) {
    if !cache.is_enabled() {
        return;
    }
    if append_record_merge_scans(cache, entries) {
        mark_cache_stale(cache);
    }
}

/// One parsed file's validated cache tables and identity.
pub struct ParsedFileRecord<'link> {
    pub key: Key<'link>,
    pub data: &'link [u8],
    pub nsyms: u32,
    pub first_global: u32,
    pub strtab_len: u64,
    pub symtab_hash: u64,
    pub meta: &'link [GsymMeta],
    pub sig: &'link [GsymMeta],
    pub seclens: &'link [SectionNameLength],
    pub hit: bool,
}

/// Note a file's table (hit or miss) for the teardown write.
pub fn record<'link>(
    cache: CacheRecorder<'link>,
    input: &ParsedFileRecord<'link>,
) -> Option<CacheRecordId> {
    let &ParsedFileRecord {
        key,
        data,
        nsyms,
        first_global,
        strtab_len,
        symtab_hash,
        meta,
        sig,
        seclens,
        hit,
    } = input;
    if !cache.is_enabled() {
        return None;
    }
    if !hit {
        mark_cache_stale(cache);
    }
    push_record(
        cache,
        Record {
            path: key.path,
            size: data.len() as u64,
            mtime_ns: key.mtime_ns,
            stamp: key.stamp,
            nsyms,
            first_global,
            strtab_len,
            symtab_hash,
            meta,
            sig,
            seclens,
            gcpre: None,
            mergescan: Vec::new(),
            data,
            jobs: Vec::new(),
            deletions: Vec::new(),
            sym_slots: Vec::new(),
            fde_slots: Vec::new(),
            dynsym_slots: Vec::new(),
        },
    )
}

/// Write the cache if anything changed. Runs in the teardown child, after
/// the parent has been released, where there is one. The cache is an
/// accelerator rather than linker state, so persistence failure is
/// deliberately non-fatal and a stale commit marker forces a future miss.
///
/// In the `foreground` (Windows, or no fork), the build waits for this, so
/// inputs larger than `FOREGROUND_HASH_LIMIT` are recorded unhashed: a later
/// timestamp change then counts as a content change, which the patch paths
/// check for themselves. A Debug clang.exe link reads 6 GB of libraries.
pub fn persist_best_effort(cache: FinalizedCache<'_>, foreground: bool) {
    let (cache, pending) = cache.into_parts();
    if try_persist(cache, pending, foreground).is_err() {
        disown_output_best_effort(cache);
    }
}

/// Stop the loaded cache vouching for an output it does not describe, when
/// a rewrite was due but none was stored (persistence failed, or the
/// recording could not be finished): zero its argument keys, which every
/// null and patch proof checks first, before output finalization stamps
/// this output's identity into it. Its parse tables, keyed by each input's
/// own identity, stay usable.
pub fn disown_output_best_effort(cache: CacheCommit<'_>) {
    let file = (cache.cache_path().zip(cache.read().loaded()))
        .and_then(|(path, loaded)| open_loaded_cache(path, loaded.file));
    if let Some(file) = file {
        // The rename key first: alone, it would still admit a rename proof.
        for patch in [
            CacheHeader::rename_args_hash_patch(0),
            CacheHeader::args_hash_patch(0),
        ] {
            let _ = write_at(&file, patch.bytes(), patch.offset() as u64);
        }
    }
}

const FOREGROUND_HASH_LIMIT: usize = 4 << 20;

/// Whether any file this link read differs from the cache's note of it
/// (size, times, or a racy read), or has none: archives and shared
/// libraries keep no parse tables to go stale, so only their notes say
/// they changed. Kept, an old note would prove a later link against
/// contents this link did not read.
fn notes_moved(stored: &[u8], offset: usize, notes: &[bald_input_cache_state::Note<'_>]) -> bool {
    let Some(mut decoded) = bald_input_cache_notes::DecodedCacheNotes::decode(stored, offset)
    else {
        return true;
    };
    let mut known = std::collections::HashMap::with_capacity(decoded.counts.notes);
    for _ in 0..decoded.counts.notes {
        let Some(note) = decoded.cursor.next_note() else {
            return true;
        };
        known.insert(note.path, (note.size, note.mtime_ns, note.stamp));
    }
    notes.iter().any(|note| {
        note.racy
            || known.get(note.path.as_str())
                != Some(&(note.size, note.time.mtime_ns, note.time.stamp))
    })
}

/// Where one record's variable-length tables go in the cache file.
struct EntryPlan<'r, 'link> {
    meta: usize,
    sig: usize,
    seclens: usize,
    gc: usize,
    gc_len: usize,
    gc_plan: Option<GcPreEncodePlan<'link>>,
    mergescan: usize,
    mergescan_len: usize,
    mergescan_plan: MergeScanEncodePlan<'r, 'link>,
    patch: usize,
    patch_len: usize,
}

fn try_persist(
    cache: CacheCommit<'_>,
    pending: PendingCacheData<'_>,
    foreground: bool,
) -> std::io::Result<()> {
    let (Some(path), Some(output_path), Some(name_hash_keys)) = (
        cache.cache_path(),
        cache.output_path(),
        cache.name_hash_keys(),
    ) else {
        return Ok(());
    };
    let read = cache.read();
    if fast_relink_committed(read) {
        // A null link changed nothing; try_null_link already refreshed the
        // output mtime field in place.
        return Ok(());
    }
    // Any full link disarms the repeated-warm route, including a full link
    // whose cache remains structurally reusable and therefore is not
    // rewritten below.
    set_recent_fast_relink_best_effort(cache, false);
    let out_stat = output_identity(cache, output_path);
    let Some(arguments) = args_identity(read) else {
        return Ok(());
    };
    let args_hash = arguments.args_hash();
    let rename_args_hash = arguments.rename_args_hash();
    let eff_args = if null_allowed(read) && out_stat.is_some() {
        args_hash
    } else {
        0
    };
    let eff_rename_args = if eff_args != 0 { rename_args_hash } else { 0 };
    // A rewrite is due when any input changed, or the stored null-path
    // state (args hash, notes) doesn't describe this invocation. Otherwise
    // only the output's identity moved — patch it in place.
    let stored = read.loaded();
    let needs_rewrite = cache_stale(read)
        || stored.is_none_or(|l| l.args_hash != eff_args || (l.notes.is_empty() && eff_args != 0))
        || stored.is_some_and(|l| notes_moved(l.notes, l.notes_off, &pending.notes));
    if !needs_rewrite {
        // Nothing structural changed; output finalization (called by teardown
        // right after) re-stamps the output identity in place.
        return Ok(());
    }
    let PendingCacheData {
        records,
        mut notes,
        mut misses,
        direct_inputs,
        output: output_metadata,
    } = pending;
    notes.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    notes.dedup_by(|a, b| a.path == b.path);
    misses.sort_unstable();
    misses.dedup();
    if records.is_empty() && eff_args == 0 {
        return Err(std::io::Error::other("no cache is worth storing"));
    }
    let count = records.len();
    let incremental = incremental_enabled(read);
    let symbol_tables = output_metadata.symbol_tables();
    let symtab_off = symbol_tables.symtab_offset().unwrap_or(0);
    let has_dynsym = symbol_tables.dynsym_offset().is_some();
    let dynsym_off = symbol_tables.dynsym_offset().unwrap_or(0);
    let paths_off = CacheHeader::data_offset(count)
        .ok_or_else(|| std::io::Error::other("cache entry table size overflow"))?;
    let paths_len = records.iter().try_fold(0usize, |total, record| {
        total
            .checked_add(record.path.len())
            .ok_or_else(|| std::io::Error::other("cache path table size overflow"))
    })?;
    let mut layout = CacheLayout::new(paths_off);
    layout.take(paths_len)?;
    layout.align(align_of::<GsymMeta>())?;
    // Patch blobs, one per record (None when the object is ineligible:
    // LoongArch, malformed, or nothing was recorded for it). Fingerprinting
    // hashes the inputs again: cheap here, in the lingering child, and what
    // makes shape-preserving patches provable later. Each fingerprint is
    // encoded and dropped at once; holding all of a big link's at a time
    // took gigabytes.
    let blobs = parallel_map(
        &records,
        |r| r.data.len(),
        |r| -> std::io::Result<Option<Vec<u8>>> {
            let mut placed = Vec::new();
            for job in r.jobs.iter() {
                let index = job.section.index();
                if placed.len() <= index {
                    placed.resize(index + 1, false);
                }
                placed[index] = true;
            }
            let placed = |i: usize| placed.get(i) == Some(&true);
            let Some(fingerprint) = fingerprint_for_cache(r.data, incremental, &placed) else {
                return Ok(None);
            };
            let plan = PatchBlobPlan::new(PatchBlobInputs {
                fingerprint: &fingerprint,
                jobs: &r.jobs,
                deletions: &r.deletions,
                symtab_slots: &r.sym_slots,
                dynsym_slots: &r.dynsym_slots,
                fde_slots: &r.fde_slots,
                incremental,
                data: r.data,
                has_dynsym,
                symtab_off,
                dynsym_off,
            })
            .ok_or_else(|| std::io::Error::other("invalid patch cache record layout"))?;
            let mut blob = vec![0; plan.encoded_len()];
            plan.encode_into(&mut blob)
                .ok_or_else(|| std::io::Error::other("patch cache write diverged from its plan"))?;
            // The fingerprint read the live mapping, which a rewrite since
            // the link shows; recorded beside the link's times, it would
            // vouch for bytes the output never held. (A racy record keeps
            // its stamp inverted, so that it never matches: either is the
            // link's.)
            let unmoved = time_now(r.path, r.size).is_some_and(|now| {
                now.mtime_ns == r.mtime_ns && (now.stamp == r.stamp || now.stamp == !r.stamp)
            }) || bald_input_cache_io::vanished(r.path);
            Ok(unmoved.then_some(blob))
        },
    )
    .into_iter()
    .collect::<std::io::Result<Vec<_>>>()?;
    // Hashing every input here is the point of writing the cache in the
    // lingering child: the parent/build system is already free. So is the
    // build, though, to rewrite an input while it is hashed: a mapped input
    // shows the new bytes, which must not be recorded beside the old times.
    let note_hashes = parallel_map(
        &notes,
        |note| note.data.len(),
        |note| {
            note.content_hash.unwrap_or_else(|| {
                if foreground && note.data.len() > FOREGROUND_HASH_LIMIT {
                    return UNKNOWN_CONTENT_HASH;
                }
                let hash = probe_hash(note.data);
                if time_now(&note.path, note.size) == Some(note.time)
                    || bald_input_cache_io::vanished(&note.path)
                {
                    hash
                } else {
                    UNKNOWN_CONTENT_HASH
                }
            })
        },
    );
    let mut plans = Vec::with_capacity(count);
    for (r, blob) in records.iter().zip(&blobs) {
        let meta = layout.take(std::mem::size_of_val(r.meta))?;
        let sig = layout.take(std::mem::size_of_val(r.sig))?;
        let seclens = layout.take(std::mem::size_of_val(r.seclens))?;
        layout.align(8)?;
        let gc_plan = r
            .gcpre
            .map(|parts| {
                parts
                    .encode_plan()
                    .ok_or_else(|| std::io::Error::other("invalid GC cache record layout"))
            })
            .transpose()?;
        let gc_len = gc_plan.map_or(0, |plan| plan.encoded_len());
        let gc = layout.take(gc_len)?;
        layout.align(8)?;
        let mergescan_plan = MergeScanEncodePlan::new(&r.mergescan)
            .ok_or_else(|| std::io::Error::other("invalid merge-scan cache record layout"))?;
        let mergescan_len = mergescan_plan.encoded_len();
        let mergescan = layout.take(mergescan_len)?;
        layout.align(8)?;
        let patch_len = blob.as_ref().map_or(0, Vec::len);
        let patch = layout.take(patch_len)?;
        plans.push(EntryPlan {
            meta,
            sig,
            seclens,
            gc,
            gc_len,
            gc_plan,
            mergescan,
            mergescan_len,
            mergescan_plan,
            patch,
            patch_len,
        });
        layout.align(8)?;
    }
    let notes_off = layout.position();
    let notes_len = cache_notes_encoded_len(
        notes.iter().map(|note| note.path.as_str()),
        misses.iter().map(String::as_str),
        direct_inputs.iter().copied(),
    )
    .ok_or_else(|| std::io::Error::other("cache notes size overflow"))?;
    layout.take(notes_len)?;
    let total = layout.position();
    // An anonymous mapping, not the heap: the heap prefers huge pages, and
    // faulting a whole cache image's worth of them on a fragmented host
    // stalled in memory compaction for seconds.
    let mut image = memmap2::MmapMut::map_anon(total.max(1))?;
    let buf = &mut image[..total];
    let output = out_stat.unwrap_or_default();
    let build_id = output_metadata.build_id();
    let build_id_offset = build_id.map_or(0, |record| record.descriptor_offset());
    let build_id_len = build_id.map_or(0, |record| record.descriptor_len());
    let build_id_kind = build_id.map_or(0, |record| record.wire_kind());
    CacheHeader {
        entry_count: count,
        args_hash: eff_args,
        rename_args_hash: eff_rename_args,
        output,
        notes_offset: notes_off,
        notes_len,
        build_id_offset,
        build_id_len,
        build_id_kind,
        incremental,
        recent_relink: false,
    }
    .encode_into(name_hash_keys, &mut *buf);
    encode_cache_notes(
        notes
            .iter()
            .zip(&note_hashes)
            .map(|(note, &content_hash)| CacheNoteRecord {
                path: note.path.as_str(),
                size: note.size,
                time: NoteTime {
                    stamp: if note.racy { 0 } else { note.time.stamp },
                    ..note.time
                },
                content_hash,
            }),
        misses.iter().map(String::as_str),
        direct_inputs.iter().copied(),
        cache_range_mut(&mut *buf, notes_off, notes_len)?,
    )
    .ok_or_else(|| std::io::Error::other("cache notes exceed their wire representation"))?;
    bald_input_cache_format::seal_notes(&mut *buf)
        .ok_or_else(|| std::io::Error::other("cache notes cannot be sealed"))?;
    let mut path_cursor = paths_off;
    for (i, ((r, plan), blob)) in records.iter().zip(&plans).zip(&blobs).enumerate() {
        CacheEntryRecord {
            path_offset: path_cursor,
            path_len: r.path.len(),
            size: r.size,
            mtime_ns: r.mtime_ns,
            stamp: r.stamp,
            symbol_count: r.nsyms,
            first_global: r.first_global,
            string_table_len: r.strtab_len,
            metadata_offset: plan.meta,
            symbol_table_hash: r.symtab_hash,
            metadata_count: r.meta.len(),
            signature_offset: plan.sig,
            signature_count: r.sig.len(),
            section_lengths_offset: plan.seclens,
            section_lengths_count: r.seclens.len(),
            gc_precompute_offset: plan.gc,
            gc_precompute_len: plan.gc_len,
            merge_scan_offset: plan.mergescan,
            merge_scan_len: plan.mergescan_len,
            patch_offset: plan.patch,
            patch_len: plan.patch_len,
        }
        .encode_at(&mut *buf, i)
        .ok_or_else(|| {
            std::io::Error::other("cache entry fields exceed their wire representation")
        })?;
        cache_range_mut(&mut *buf, path_cursor, r.path.len())?.copy_from_slice(r.path.as_bytes());
        path_cursor = path_cursor
            .checked_add(r.path.len())
            .ok_or_else(|| std::io::Error::other("cache path cursor overflow"))?;
        for (offset, bytes) in [
            (plan.meta, bytemuck::cast_slice::<_, u8>(r.meta)),
            (plan.sig, bytemuck::cast_slice(r.sig)),
            (plan.seclens, bytemuck::cast_slice(r.seclens)),
        ] {
            cache_range_mut(&mut *buf, offset, bytes.len())?.copy_from_slice(bytes);
        }
        if let Some(gc_plan) = plan.gc_plan {
            gc_plan
                .encode_into(cache_range_mut(&mut *buf, plan.gc, plan.gc_len)?)
                .ok_or_else(|| std::io::Error::other("GC cache write diverged from its plan"))?;
        }
        plan.mergescan_plan
            .encode_into(cache_range_mut(
                &mut *buf,
                plan.mergescan,
                plan.mergescan_len,
            )?)
            .ok_or_else(|| {
                std::io::Error::other("merge-scan cache write diverged from its plan")
            })?;
        if let Some(blob) = blob {
            cache_range_mut(&mut *buf, plan.patch, plan.patch_len)?.copy_from_slice(blob);
        }
    }
    for i in 0..count {
        CacheEntryRecord::seal_at(&mut *buf, i)
            .ok_or_else(|| std::io::Error::other("cache entry regions out of bounds"))?;
    }
    replace_cache_atomically(path, buf)
}

/// Map `items` on scoped threads, largest first. The teardown child hashes
/// every input byte twice; on one thread that took seconds on debug links.
/// Capped so the child leaves room for a link that starts while it runs.
fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    weight: impl Fn(&T) -> usize,
    map: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    const MAX_THREADS: usize = 16;
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_THREADS)
        .min(items.len());
    if threads <= 1 {
        return items.iter().map(map).collect();
    }
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_unstable_by_key(|&index| std::cmp::Reverse(weight(&items[index])));
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut done = Vec::new();
        while let Some(&index) = order.get(next.fetch_add(1, Ordering::Relaxed)) {
            done.push((index, map(&items[index])));
        }
        done
    };
    let mut slots: Vec<Option<R>> = std::iter::repeat_with(|| None).take(items.len()).collect();
    std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..threads).map(|_| scope.spawn(worker)).collect();
        let own = worker();
        for (index, value) in helpers
            .into_iter()
            .flat_map(|helper| {
                helper
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .chain(own)
        {
            slots[index] = Some(value);
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.expect("every index is claimed once"))
        .collect()
}

fn cache_temporary_path(path: &Path) -> PathBuf {
    path.with_extension(format!("bald-cache.tmp.{}", std::process::id()))
}

fn replace_cache_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let temporary = cache_temporary_path(path);
    let result = std::fs::write(&temporary, bytes).and_then(|()| std::fs::rename(&temporary, path));
    let Err(error) = result else {
        return Ok(());
    };

    match std::fs::remove_file(&temporary) {
        Ok(()) => Err(error),
        Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => Err(error),
        Err(cleanup) => Err(std::io::Error::new(
            error.kind(),
            format!(
                "{error}; also failed to remove cache temporary {}: {cleanup}",
                temporary.display()
            ),
        )),
    }
}

/// Set in a merge-scan blob's width tag when its fragment records carry their
/// second hash.
pub const MERGE_SCAN_HASHED2: u32 = 1 << 31;

/// Merge-scan blob: `u32 nsecs, u32 offsets_bytes`, then per section `u32 shndx,
/// u32 nfrags, offsets bytes, pad-to-8, frags bytes` — frag tables carry
/// u64 hashes, so every frags run starts 8-aligned within the 8-aligned
/// blob. The width tag lets one binary safely select either monomorphized
/// shard count after an input-set change; mismatched records are ignored.
#[derive(Clone, Copy)]
struct MergeScanEncodePlan<'records, 'link> {
    sections: &'records [MergeScanSec<'link>],
    section_count: u32,
    offsets_bytes: u32,
    encoded_len: usize,
}

impl<'records, 'link> MergeScanEncodePlan<'records, 'link> {
    fn new(sections: &'records [MergeScanSec<'link>]) -> Option<Self> {
        if sections.is_empty() {
            return Some(Self {
                sections,
                section_count: 0,
                offsets_bytes: 0,
                encoded_len: 0,
            });
        }
        let section_count = u32::try_from(sections.len()).ok()?;
        let offsets_len = sections.first()?.offsets.len();
        let offsets_bytes = u32::try_from(offsets_len).ok()?;
        if sections
            .iter()
            .any(|section| section.offsets.len() != offsets_len)
        {
            return None;
        }
        let mut encoded_len = 8usize;
        for section in sections {
            encoded_len = encoded_len.checked_add(8)?.checked_add(offsets_len)?;
            encoded_len = encoded_len.checked_next_multiple_of(8)?;
            encoded_len = encoded_len.checked_add(section.frags.len())?;
        }
        Some(Self {
            sections,
            section_count,
            offsets_bytes,
            encoded_len,
        })
    }

    fn encoded_len(self) -> usize {
        self.encoded_len
    }

    fn encode_into(self, buf: &mut [u8]) -> Option<()> {
        if buf.len() != self.encoded_len {
            return None;
        }
        if self.sections.is_empty() {
            return Some(());
        }
        let write = |buf: &mut [u8], offset: usize, bytes: &[u8]| -> Option<()> {
            let end = offset.checked_add(bytes.len())?;
            buf.get_mut(offset..end)?.copy_from_slice(bytes);
            Some(())
        };
        write(buf, 0, &self.section_count.to_le_bytes())?;
        // The width tag's top bit says every fragment record carries its
        // second hash.
        let hashed2 = self.sections.iter().all(|section| section.hashed2);
        let width = self.offsets_bytes | if hashed2 { MERGE_SCAN_HASHED2 } else { 0 };
        write(buf, 4, &width.to_le_bytes())?;
        let mut offset = 8usize;
        for section in self.sections {
            write(buf, offset, &section.shndx.get().to_le_bytes())?;
            write(buf, offset.checked_add(4)?, &section.nfrags.to_le_bytes())?;
            offset = offset.checked_add(8)?;
            write(buf, offset, section.offsets)?;
            offset = offset
                .checked_add(section.offsets.len())?
                .checked_next_multiple_of(8)?;
            write(buf, offset, section.frags)?;
            offset = offset.checked_add(section.frags.len())?;
        }
        (offset == self.encoded_len).then_some(())
    }
}

/// A file's times now, while it is still the size the link saw: the same
/// as the link's, and what was read of its mapping since is what the link
/// read.
fn time_now(path: impl AsRef<Path>, size: u64) -> Option<NoteTime> {
    let metadata = std::fs::metadata(path).ok()?;
    (metadata.len() == size).then(|| note_time(&metadata))
}

/// Fuzzing entry (hidden): the on-disk decoders behind the warm-relink
/// cache, which lives on disk where torn writes and corruption are facts of
/// life. A corrupted cache must never panic.
#[doc(hidden)]
pub fn fuzz_decoders(data: &[u8]) {
    let _ = decode_patch_blob(data);
    let _ = eh_records(data);
    let _ = GcPreParts::decode(data, data.len() % 97, data.len() % 13);
}

#[cfg(test)]
mod mergescan_tests {
    use super::*;

    #[test]
    fn cache_layout_rejects_overflow_and_out_of_plan_writes() {
        let mut layout = CacheLayout::new(usize::MAX);
        assert!(layout.take(1).is_err());

        let mut layout = CacheLayout::new(usize::MAX - 3);
        assert!(layout.align(8).is_err());

        let mut bytes = [0u8; 4];
        assert!(cache_range_mut(&mut bytes, 3, 2).is_err());
    }

    #[test]
    fn failed_cache_replacement_removes_its_temporary() {
        let directory = std::env::temp_dir().join(format!(
            "bald-cache-replace-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let path = directory.join("cache");
        std::fs::create_dir(&directory).unwrap();
        // Renaming a file over a directory fails on every supported platform.
        std::fs::create_dir(&path).unwrap();
        let temporary = cache_temporary_path(&path);

        assert!(replace_cache_atomically(&path, b"cache").is_err());
        assert!(!temporary.exists(), "failed rewrite leaked {temporary:?}");

        std::fs::remove_dir(&path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    /// An input rewritten in place, even to the same size, no longer
    /// vouches for the bytes the link read.
    #[test]
    fn rewritten_input_moves_its_times() {
        let path = std::env::temp_dir().join(format!(
            "bald-cache-unmoved-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, b"AAAA").unwrap();
        let time = note_time(&std::fs::metadata(&path).unwrap());
        assert_eq!(time_now(&path, 4), Some(time));
        assert_eq!(time_now(&path, 5), None);
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&path, b"BBBB").unwrap();
        assert!(time_now(&path, 4).is_some_and(|now| now != time));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(time_now(&path, 4), None);
    }

    #[test]
    fn encoded_blob_records_the_offset_table_width() {
        static OFFSETS: [u8; 36] = [0; 36];
        static FRAGS: [u8; 28] = [0; 28];
        for hashed2 in [false, true] {
            let secs = [MergeScanSec {
                shndx: bald_input_types::SectionId::from_u32(7),
                nfrags: 1,
                offsets: &OFFSETS,
                frags: &FRAGS,
                hashed2,
            }];
            let plan = MergeScanEncodePlan::new(&secs).unwrap();
            let mut short = vec![0; plan.encoded_len() - 1];
            assert!(plan.encode_into(&mut short).is_none());
            let mut blob = vec![0; plan.encoded_len()];
            plan.encode_into(&mut blob).unwrap();
            assert_eq!(u32::from_le_bytes(blob[0..4].try_into().unwrap()), 1);
            let flag = if hashed2 { MERGE_SCAN_HASHED2 } else { 0 };
            assert_eq!(
                u32::from_le_bytes(blob[4..8].try_into().unwrap()),
                OFFSETS.len() as u32 | flag
            );
        }
    }
}
