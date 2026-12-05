use bald_cache_gc_codec::{GcPreEncodePlan, GcPreParts};
use bald_input_cache_fingerprint::decode_patch_blob;
use bald_input_cache_format::{
    CacheEntryRecord, CacheHeader, CacheOutputIdentity, Key, MergeScanSec, OUTPUT_DIGEST_LEN,
};
use bald_input_cache_io::output_digest::{confirm, seal, take};
use bald_input_cache_io::time_now;
use bald_input_cache_io::{
    mtime_moves_at_writeback, mtime_moves_at_writeback_at, open_loaded_cache, stat_path, touch_modified, write_at,
};
use bald_input_cache_notes::{CacheNoteRecord, cache_notes_encoded_len, encode_cache_notes};
use bald_input_cache_prepare::{OutputGeometry, Prepared, fresh};
use bald_input_cache_state::{
    CacheCommit, CacheRead, CacheRecorder, FinalizedCache, PendingCacheData, Record, append_record_merge_scans,
    args_identity, cache_stale, fast_relink_committed, incremental_enabled, mark_cache_stale, null_allowed,
    output_digests, push_record, record_settled_output, recorded_build_id, set_recent_fast_relink_best_effort,
    set_record_gcpre, settled_output,
};
use bald_input_fingerprint::{UNKNOWN_CONTENT_HASH, eh_records, probe_hash};
use bald_input_name::NoteTime;
use bald_input_types::{CacheRecordId, GsymMeta, SectionNameLength};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
mod parallel;
use bald_input_cache_types::layout::{CacheLayout, cache_range_mut};
use parallel::parallel_map;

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
fn sealed(cache: CacheCommit<'_>, out: &Path, identity: CacheOutputIdentity) -> CacheOutputIdentity {
    let digests = output_digests(cache.read());
    match digests.and_then(|digests| digests.released()) {
        Some(released) => {
            let confirmed = confirm(identity, out, released);
            if digests.is_some_and(bald_input_cache_io::output_digest::OutputDigests::required)
                && confirmed.identity().size == identity.identity().size
            {
                confirmed.with_digest(released)
            } else {
                confirmed
            }
        }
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
pub fn output_identity(cache: CacheCommit<'_>, out: &Path) -> Option<CacheOutputIdentity> {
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
    let Some(file) = cache.read().loaded().and_then(|loaded| open_loaded_cache(cache_path, loaded.file)) else {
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
    // Even another racy entry cannot prove the bytes this invocation read.
    if key.racy {
        return None;
    }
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
        && e.tables_intact(loaded.key_check))
    .then(|| {
        e.validated.store(true, Ordering::Release);
        CachedParseTables { globals: e.meta, comdat_signatures: e.sig, section_name_lengths: e.seclens }
    })
}

/// Whether every cached name length stays inside the string table, as the
/// symbol-table walks that slice names by them without a check assume.
fn names_in_bounds(globals: &[GsymMeta], st_names: impl Iterator<Item = u32>, strtab_len: usize) -> bool {
    globals
        .iter()
        .zip(st_names)
        .all(|(meta, st_name)| meta.len == 0 || (st_name as usize).saturating_add(meta.len as usize) < strtab_len)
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
pub fn record<'link>(cache: CacheRecorder<'link>, input: &ParsedFileRecord<'link>) -> Option<CacheRecordId> {
    let &ParsedFileRecord { key, data, nsyms, first_global, strtab_len, symtab_hash, meta, sig, seclens, hit } = input;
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
            opaque: Box::default(),
            deletions: Vec::new(),
            sym_slots: Vec::new(),
            fde_slots: Vec::new(),
            dynsym_slots: Vec::new(),
        },
    )
}

/// Write the cache if anything changed. Runs in the teardown child, after
/// the parent has been released. Persistence failure forces a cache miss.
///
/// Foreground persistence skips hashing large, settled inputs. Racy inputs
/// still get a digest so an unchanged link can prove their contents.
pub fn persist_best_effort(cache: FinalizedCache<'_>, foreground: bool) {
    let (cache, pending) = cache.into_parts();
    if try_persist(cache, pending, foreground).is_err() {
        disown_output_best_effort(cache);
    }
}

/// Clear both reuse keys before finalization can associate an old cache with
/// an output whose refresh failed. Input-identity-keyed tables remain usable.
pub fn disown_output_best_effort(cache: CacheCommit<'_>) {
    let _ = disown_output(cache);
}

/// Invalidate both reuse keys; retain recording if either write fails.
pub fn disown_output(cache: CacheCommit<'_>) -> std::io::Result<()> {
    let Some((path, loaded)) = cache.cache_path().zip(cache.read().loaded()) else {
        return Ok(());
    };
    let file = open_loaded_cache(path, loaded.file)
        .ok_or_else(|| std::io::Error::other("loaded cache changed before invalidation"))?;
    // Eagerly attempt both writes, rename first, even if either fails.
    [CacheHeader::withdraw_rename_patch(), CacheHeader::withdraw_strict_patch()]
        .map(|patch| write_at(&file, patch.bytes(), patch.offset() as u64).map(|_| ()))
        .into_iter()
        .collect()
}

const FOREGROUND_HASH_LIMIT: usize = 4 << 20;
/// The archive members' bytes a link that persists on its caller's path
/// hashes for the first patch: more is left to that patch's proofs.
const FOREGROUND_MEMBER_BYTES: usize = 64 << 20;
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

fn try_persist(cache: CacheCommit<'_>, pending: PendingCacheData<'_>, foreground: bool) -> std::io::Result<()> {
    let (Some(path), Some(output_path), Some(name_hash_keys)) =
        (cache.cache_path(), cache.output_path(), cache.name_hash_keys())
    else {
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
    let eff_args = if null_allowed(read) && out_stat.is_some() { args_hash } else { 0 };
    let eff_rename_args = if eff_args != 0 { rename_args_hash } else { 0 };
    // A rewrite is due when any input changed, or the stored null-path
    // state (args hash, notes) doesn't describe this invocation. Otherwise
    // only the output's identity moved — patch it in place.
    let stored = read.loaded();
    let needs_rewrite = cache_stale(read)
        || stored.is_none_or(|l| l.args_hash != eff_args || (l.notes.is_empty() && eff_args != 0))
        || stored.is_some_and(|l| {
            bald_input_cache_notes::retained::notes_moved(
                l.notes,
                l.notes_off,
                pending.notes.iter().map(|n| (n.path.as_str(), n.size, n.time, n.racy)),
            )
        });
    if !needs_rewrite {
        if let Some(loaded) = stored {
            let file = open_loaded_cache(path, loaded.file)
                .ok_or_else(|| std::io::Error::other("cache changed before generation publication"))?;
            if loaded.code_root != pending.code_root {
                let invalid = CacheHeader::output_identity_patch(loaded.output().disowned());
                write_at(&file, invalid.bytes(), invalid.offset() as u64)?;
                let patch = CacheHeader::code_root_patch(pending.code_root);
                write_at(&file, patch.bytes(), patch.offset() as u64)?;
            }
            let patch = CacheHeader::generation_patch(pending.generation);
            write_at(&file, patch.bytes(), patch.offset() as u64)?;
        }
        // Nothing structural changed; output finalization (called by teardown
        // right after) re-stamps the output identity in place.
        return Ok(());
    }
    let PendingCacheData {
        generation,
        code_root,
        mut records,
        mut notes,
        dependency_order,
        mut misses,
        direct_inputs,
        output: output_metadata,
    } = pending;
    bald_input_cache_notes::sort_notes(&mut notes, &dependency_order, |note| &note.path);
    notes.dedup_by(|a, b| a.path == b.path);
    bald_elf_archive_patch::tell_apart(&notes, &mut records);
    records.extend(bald_elf_archive_patch::archive_records(&notes));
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
    let geometry =
        OutputGeometry { incremental, slots: output_metadata.text_slots(), has_dynsym, symtab_off, dynsym_off };
    let paths_off =
        CacheHeader::data_offset(count).ok_or_else(|| std::io::Error::other("cache entry table size overflow"))?;
    let paths_len = records.iter().try_fold(0usize, |total, record| {
        total.checked_add(record.path.len()).ok_or_else(|| std::io::Error::other("cache path table size overflow"))
    })?;
    let mut layout = CacheLayout::new(paths_off);
    layout.take(paths_len)?;
    layout.align(align_of::<GsymMeta>())?;
    let archives = bald_elf_archive_patch::ArchiveInputs::new(&notes, &records);
    // Large stable inputs can retain a digest; do not rehash them merely to share a stat.
    let memo = bald_input_cache_types::note_hash::HashMemo::new(&notes, 64 << 10);
    let refresh = stored
        .filter(|_| !incremental && !has_dynsym)
        .and_then(|l| bald_input_cache_refresh::Refresh::new(l, eff_args, symtab_off));
    let size_relocations = AtomicBool::new(false);
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(16);
    let blobs = parallel_map(
        threads,
        &records,
        |r| r.data.len(),
        |r| -> std::io::Result<Option<Prepared>> {
            if r.data.starts_with(b"!<arch>\n") || r.data.starts_with(b"!<thin>\n") {
                return Ok(archives.record_blob(r).map(Prepared::Encoded));
            }
            let hash = memo.prepare(r.path, r.data, r.size, (r.mtime_ns, r.stamp));
            let blob = if let Some(blob) = refresh.as_ref().and_then(|f| f.record(r, hash.map(|h| h.1))) {
                Prepared::Encoded(blob)
            } else {
                let (prepared, sized) = fresh(r, archives.stable_data(r), geometry, memo.stable(hash))?;
                if sized {
                    size_relocations.store(true, Ordering::Relaxed);
                }
                let Some(blob) = prepared else {
                    return Ok(None);
                };
                blob
            };
            let size = memo.source_size(r.path, r.size);
            let unmoved = memo.validate(
                hash,
                (r.mtime_ns, r.stamp),
                if memo.stable(hash) { None } else { time_now(source_path(read, r.path), size) },
                || bald_input_cache_io::vanished(source_path(read, r.path)),
            );
            Ok((unmoved && archives.stable_data(r).len() == r.data.len()).then_some(blob))
        },
    )
    .into_iter()
    .collect::<std::io::Result<Vec<_>>>()?;
    // Retain digests for substantial recordings; unproven bytes are rechecked.
    let retained = stored.and_then(|l| {
        bald_input_cache_notes::retained::RetainedNotes::for_large_inputs(
            l.notes,
            l.notes_off,
            notes.iter().filter(|n| !n.racy && n.content_hash.is_none()).map(|n| n.data.len()),
        )
    });
    // What other links hashed already: the objects a build's links share.
    let shared = (!foreground).then(bald_input_shared_digests::Store::open_default).flatten();
    let note_hashes = parallel_map(
        threads,
        &notes,
        |note| {
            if note.content_hash.is_none() { note.data.len() } else { 0 }
        },
        |note| {
            let current = || time_now(source_path(read, &note.path), note.size) == Some(note.time);
            memo.get_or_else(note, current, || {
                if foreground && !note.racy && note.data.len() > FOREGROUND_HASH_LIMIT {
                    return UNKNOWN_CONTENT_HASH;
                }
                let probed =
                    read.probe_digests().and_then(|d| d.get(&source_path(read, &note.path), note.data, note.time));
                let hash = probed
                    .or_else(|| {
                        retained
                            .as_ref()
                            .filter(|_| !note.racy)
                            .and_then(|r| r.content_hash(&note.path, note.size, note.time))
                            .filter(|&hash| hash != UNKNOWN_CONTENT_HASH)
                            .filter(|_| !note.stable || current())
                    })
                    .or_else(|| {
                        // The file the link mapped, as it still is.
                        let mapped = !note.stable && !note.racy && note.data.len() as u64 == note.size;
                        let path = source_path(read, &note.path);
                        let store = shared.as_ref().filter(|_| mapped)?;
                        store.digest(&path, note.size, note.time, || probe_hash(note.data))
                    })
                    .unwrap_or_else(|| probe_hash(note.data));
                if note.stable || current() || bald_input_cache_io::vanished(source_path(read, &note.path)) {
                    hash
                } else {
                    UNKNOWN_CONTENT_HASH
                }
            })
        },
    );
    if let Some(shared) = shared {
        shared.publish();
    }
    let mut plans = Vec::with_capacity(count);
    for (r, blob) in records.iter().zip(&blobs) {
        let meta = layout.take(std::mem::size_of_val(r.meta))?;
        let sig = layout.take(std::mem::size_of_val(r.sig))?;
        let seclens = layout.take(std::mem::size_of_val(r.seclens))?;
        layout.align(8)?;
        let gc_plan = r
            .gcpre
            .map(|parts| parts.encode_plan().ok_or_else(|| std::io::Error::other("invalid GC cache record layout")))
            .transpose()?;
        let gc_len = gc_plan.map_or(0, |plan| plan.encoded_len());
        let gc = layout.take(gc_len)?;
        layout.align(8)?;
        let mergescan_plan = MergeScanEncodePlan::new(&r.mergescan)
            .ok_or_else(|| std::io::Error::other("invalid merge-scan cache record layout"))?;
        let mergescan_len = mergescan_plan.encoded_len();
        let mergescan = layout.take(mergescan_len)?;
        layout.align(8)?;
        let patch_len = blob.as_ref().map_or(0, Prepared::encoded_len);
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
        generation,
        code_root,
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
        size_relocations: size_relocations.load(Ordering::Relaxed),
    }
    .encode_into(name_hash_keys, &mut *buf);
    encode_cache_notes(
        notes.iter().zip(&note_hashes).map(|(note, &content_hash)| CacheNoteRecord {
            path: note.path.as_str(),
            size: note.size,
            time: NoteTime { stamp: if note.racy { 0 } else { note.time.stamp }, ..note.time },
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
    for (i, (r, plan)) in records.iter().zip(&plans).enumerate() {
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
        .ok_or_else(|| std::io::Error::other("cache entry fields exceed their wire representation"))?;
        cache_range_mut(&mut *buf, path_cursor, r.path.len())?.copy_from_slice(r.path.as_bytes());
        path_cursor =
            path_cursor.checked_add(r.path.len()).ok_or_else(|| std::io::Error::other("cache path cursor overflow"))?;
    }
    // Each record's tables fill their own stretch of the image, copied in
    // parallel: a debug link has gigabytes of them.
    let mut stretches = Vec::with_capacity(count);
    let mut rest = cache_range_mut(&mut *buf, 0, notes_off)?;
    for (i, plan) in plans.iter().enumerate().rev() {
        let (head, stretch) = rest
            .split_at_mut_checked(plan.meta)
            .ok_or_else(|| std::io::Error::other("cache record tables out of order"))?;
        rest = head;
        stretches.push((i, plan.meta, std::sync::Mutex::new(Some(stretch))));
    }
    let filled = parallel_map(
        threads,
        &stretches,
        |&(i, _, _)| plans[i].patch_len + plans[i].mergescan_len,
        |(i, base, stretch)| -> std::io::Result<()> {
            let (r, plan, blob) = (&records[*i], &plans[*i], &blobs[*i]);
            let mut stretch = stretch.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let stretch = stretch.take().ok_or_else(|| std::io::Error::other("cache record filled twice"))?;
            let at = |offset: usize| {
                offset.checked_sub(*base).ok_or_else(|| std::io::Error::other("cache table before its record"))
            };
            for (offset, bytes) in [
                (plan.meta, bytemuck::cast_slice::<_, u8>(r.meta)),
                (plan.sig, bytemuck::cast_slice(r.sig)),
                (plan.seclens, bytemuck::cast_slice(r.seclens)),
            ] {
                cache_range_mut(&mut *stretch, at(offset)?, bytes.len())?.copy_from_slice(bytes);
            }
            if let Some(gc_plan) = plan.gc_plan {
                gc_plan
                    .encode_into(cache_range_mut(&mut *stretch, at(plan.gc)?, plan.gc_len)?)
                    .ok_or_else(|| std::io::Error::other("GC cache write diverged from its plan"))?;
            }
            plan.mergescan_plan
                .encode_into(cache_range_mut(&mut *stretch, at(plan.mergescan)?, plan.mergescan_len)?)
                .ok_or_else(|| std::io::Error::other("merge-scan cache write diverged from its plan"))?;
            if let Some(blob) = blob {
                blob.encode_into(r, geometry, cache_range_mut(&mut *stretch, at(plan.patch)?, plan.patch_len)?)
                    .ok_or_else(|| std::io::Error::other("patch cache write diverged from its plan"))?;
            }
            Ok(())
        },
    );
    filled.into_iter().collect::<std::io::Result<()>>()?;
    let key_seed = bald_input_cache_check::key_check(name_hash_keys.words());
    for i in 0..count {
        CacheEntryRecord::seal_at(&mut *buf, i, Some(key_seed))
            .ok_or_else(|| std::io::Error::other("cache entry regions out of bounds"))?;
    }
    replace_cache_atomically(path, buf)?;
    // What each archive member the link read hashes to, for the first
    // patch to tell a rebuilt archive's unchanged members by. Off the
    // caller's path, or where there is little to hash.
    let members: Vec<&Record<'_>> = (records.iter().zip(&blobs))
        .filter(|(r, blob)| blob.is_some() && r.path.ends_with(')') && !r.data.starts_with(b"!<"))
        .map(|(r, _)| r)
        .collect();
    let bytes = members.iter().fold(0usize, |bytes, r| bytes.saturating_add(r.data.len()));
    if incremental && out_stat.is_some() && !members.is_empty() && (!foreground || bytes <= FOREGROUND_MEMBER_BYTES) {
        let hashes = parallel_map(threads, &members, |r| r.data.len(), |r| probe_hash(r.data));
        let members: Vec<(&str, u64)> = members.iter().map(|r| r.path).zip(hashes).collect();
        let scope = [&generation[..], CacheHeader::output_identity_patch(output).bytes()].concat();
        bald_input_member_hashes::save(path, &scope, &members);
    }
    if notes.len() >= 64 && read.input_snapshots_enabled() {
        let _ = bald_input_snapshots::store::publish(path, read.input_snapshots(), &notes, &note_hashes);
    }
    Ok(())
}

fn replace_cache_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    bald_atomic_write::replace_with_exchange(path, |file| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(bald_output_stage::output_mode(false)))?;
        }
        file.write_all(bytes)
    })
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
            return Some(Self { sections, section_count: 0, offsets_bytes: 0, encoded_len: 0 });
        }
        let section_count = u32::try_from(sections.len()).ok()?;
        let offsets_len = sections.first()?.offsets.len();
        let offsets_bytes = u32::try_from(offsets_len).ok()?;
        if sections.iter().any(|section| section.offsets.len() != offsets_len) {
            return None;
        }
        let mut encoded_len = 8usize;
        for section in sections {
            encoded_len = encoded_len.checked_add(8)?.checked_add(offsets_len)?;
            encoded_len = encoded_len.checked_next_multiple_of(8)?;
            encoded_len = encoded_len.checked_add(section.frags.len())?;
        }
        Some(Self { sections, section_count, offsets_bytes, encoded_len })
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
            offset = offset.checked_add(section.offsets.len())?.checked_next_multiple_of(8)?;
            write(buf, offset, section.frags)?;
            offset = offset.checked_add(section.frags.len())?;
        }
        (offset == self.encoded_len).then_some(())
    }
}

/// Fuzz on-disk decoders: torn or corrupted cache data must never panic.
#[doc(hidden)]
pub fn fuzz_decoders(data: &[u8]) {
    let _ = decode_patch_blob(data);
    let _ = eh_records(data);
    let _ = GcPreParts::decode(data, data.len() % 97, data.len() % 13);
}

fn source_path<'p>(cache: CacheRead<'_>, path: &'p str) -> std::borrow::Cow<'p, Path> {
    bald_chroot::resolve(cache.chroot(), Path::new(path))
}

#[cfg(test)]
mod mergescan_tests;
