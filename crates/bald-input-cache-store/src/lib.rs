use std::sync::atomic::Ordering;

use bald_cache_gc_codec::GcPreParts;
use bald_input_cache_fingerprint::PatchBlobInputs;
use bald_input_cache_fingerprint::PatchBlobPlan;
use bald_input_cache_fingerprint::decode_patch_blob;
use bald_input_cache_format::CacheEntryRecord;
use bald_input_cache_format::CacheHeader;
use bald_input_cache_format::CacheNoteRecord;
use bald_input_cache_format::CacheOutputIdentity;
use bald_input_cache_format::Key;
use bald_input_cache_format::MergeScanSec;
use bald_input_cache_format::cache_notes_encoded_len;
use bald_input_cache_format::encode_cache_notes;
use bald_input_cache_io::{stat_path, write_at};
use bald_input_cache_state::{
    CacheCommit, CacheRead, CacheRecorder, FinalizedCache, PendingCacheData, Record,
    append_record_merge_scans, args_identity, cache_stale, fast_relink_committed,
    incremental_enabled, mark_cache_stale, null_allowed, push_record,
    set_recent_fast_relink_best_effort, set_record_gcpre, sync_output_best_effort,
};
use bald_input_fingerprint::Fingerprint;
use bald_input_fingerprint::eh_records;
use bald_input_fingerprint::fingerprint;
use bald_input_fingerprint::probe_hash;
use bald_input_types::{CacheRecordId, GsymMeta};

#[inline]
fn ignore_best_effort_io<T>(_result: std::io::Result<T>) {}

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
    sync_output_best_effort(cache);
    let Some((md, identity)) = stat_path(out) else {
        return;
    };
    if !md.is_file() {
        return;
    }
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(cache_path) {
        let patch = CacheHeader::output_identity_patch(identity);
        ignore_best_effort_io(write_at(&file, patch.bytes(), patch.offset() as u64));
    }
}

#[derive(Clone, Copy)]
pub struct CachedParseTables<'link> {
    pub globals: &'link [GsymMeta],
    pub comdat_signatures: &'link [GsymMeta],
    pub section_name_lengths: &'link [bald_input_types::SectionNameLength],
}

pub fn lookup<'link>(
    cache: CacheRead<'link>,
    key: Key<'link>,
    size: u64,
    nsyms: u32,
    first_global: u32,
    strtab_len: u64,
    symtab_hash: u64,
) -> Option<CachedParseTables<'link>> {
    let loaded = cache.loaded()?;
    let e = loaded.index.get(key.path.as_bytes())?;
    (e.size == size
        && e.mtime_ns == key.mtime_ns
        && e.nsyms == nsyms
        && e.first_global == first_global
        && e.strtab_len == strtab_len
        && e.symtab_hash == symtab_hash
        && e.meta.len() == (nsyms - first_global) as usize)
        .then(|| {
            e.validated.store(true, Ordering::Release);
            CachedParseTables {
                globals: e.meta,
                comdat_signatures: e.sig,
                section_name_lengths: e.seclens,
            }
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
/// records, under ONE pair of lock acquisitions.
///
/// The per-section form this replaces took the record-index mutex and the
/// records mutex for every section, from every worker in the scan's
/// `par_iter` — 9391 sections x 2 contended locks on the mold self-link,
/// measured at 2-5 ms of pure contention (merge_scan 1.0-1.8 ms with
/// BALD_CACHE=0 against 3.0-7.1 ms with the cache on, which is the
/// default). Recording after the parallel pass also makes each file's
/// section order deterministic — it was whatever order the workers
/// happened to finish in.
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
    pub seclens: &'link [bald_input_types::SectionNameLength],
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
            sym_slots: Vec::new(),
            fde_slots: Vec::new(),
            dynsym_slots: Vec::new(),
        },
    )
}

/// Write the cache if anything changed. Runs in the teardown child, after
/// the parent has been released — never on a link's critical path. The cache
/// is an accelerator rather than linker state, so persistence failure is
/// deliberately non-fatal and a stale commit marker forces a future miss.
pub fn persist_best_effort(cache: FinalizedCache<'_>) {
    ignore_best_effort_io(try_persist(cache));
}

fn try_persist(finalized: FinalizedCache<'_>) -> std::io::Result<()> {
    let (cache, pending) = finalized.into_parts();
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
    sync_output_best_effort(cache);
    let out_stat = stat_path(output_path)
        .filter(|(metadata, _)| metadata.is_file())
        .map(|(_, identity)| identity);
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
        || stored.is_none_or(|l| l.args_hash != eff_args || (l.notes.is_empty() && eff_args != 0));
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
        return Ok(());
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
    // Patch-support fingerprints, one per record (None when the object is
    // ineligible: riscv, malformed, or nothing was recorded for it). This
    // hashes every input's bytes again — cheap HERE, in the lingering
    // child, and it is what makes shape-preserving patches provable later.
    let fingerprints: Vec<Option<Fingerprint>> =
        records.iter().map(|r| fingerprint(r.data)).collect();
    let mut entry_meta_offs = Vec::with_capacity(count);
    for (r, fp) in records.iter().zip(&fingerprints) {
        let m = layout.take(std::mem::size_of_val(r.meta))?;
        let sg = layout.take(std::mem::size_of_val(r.sig))?;
        let sl = layout.take(std::mem::size_of_val(r.seclens))?;
        layout.align(8)?;
        let gc_plan = match r.gcpre {
            Some(parts) => Some(
                parts
                    .encode_plan()
                    .ok_or_else(|| std::io::Error::other("invalid GC cache record layout"))?,
            ),
            None => None,
        };
        let gp_len = gc_plan.map_or(0, |plan| plan.encoded_len());
        let gp = layout.take(gp_len)?;
        layout.align(8)?;
        let mergescan_plan = MergeScanEncodePlan::new(&r.mergescan)
            .ok_or_else(|| std::io::Error::other("invalid merge-scan cache record layout"))?;
        let ms_len = mergescan_plan.encoded_len();
        let ms = layout.take(ms_len)?;
        layout.align(8)?;
        let patch_plan = match fp {
            Some(fingerprint) => Some(
                PatchBlobPlan::new(PatchBlobInputs {
                    fingerprint,
                    jobs: &r.jobs,
                    symtab_slots: &r.sym_slots,
                    dynsym_slots: &r.dynsym_slots,
                    fde_slots: &r.fde_slots,
                    incremental,
                    data: r.data,
                    has_dynsym,
                    symtab_off,
                    dynsym_off,
                })
                .ok_or_else(|| std::io::Error::other("invalid patch cache record layout"))?,
            ),
            None => None,
        };
        let pb_len = patch_plan.map_or(0, |plan| plan.encoded_len());
        let pb = layout.take(pb_len)?;
        entry_meta_offs.push((
            m,
            sg,
            sl,
            gp,
            gp_len,
            ms,
            ms_len,
            pb,
            pb_len,
            gc_plan,
            mergescan_plan,
            patch_plan,
        ));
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
    let mut buf = vec![0u8; total];
    let output = out_stat.map(CacheOutputIdentity::from).unwrap_or_default();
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
    .encode_into(name_hash_keys, &mut buf);
    encode_cache_notes(
        notes.iter().map(|note| CacheNoteRecord {
            path: note.path.as_str(),
            size: note.size,
            mtime_ns: note.mtime_ns,
            // Hashing every input here is the point of writing the cache in
            // the lingering child: the parent/build system is already free.
            content_hash: note.content_hash.unwrap_or_else(|| probe_hash(note.data)),
        }),
        misses.iter().map(String::as_str),
        direct_inputs.iter().copied(),
        cache_range_mut(&mut buf, notes_off, notes_len)?,
    )
    .ok_or_else(|| std::io::Error::other("cache notes exceed their wire representation"))?;
    let mut path_cursor = paths_off;
    for (i, (r, offsets)) in records.iter().zip(&entry_meta_offs).enumerate() {
        let &(
            moff,
            soff,
            sloff,
            gpoff,
            gplen,
            msoff,
            mslen,
            pboff,
            pblen,
            gc_plan,
            mergescan_plan,
            patch_plan,
        ) = offsets;
        CacheEntryRecord {
            path_offset: path_cursor,
            path_len: r.path.len(),
            size: r.size,
            mtime_ns: r.mtime_ns,
            symbol_count: r.nsyms,
            first_global: r.first_global,
            string_table_len: r.strtab_len,
            metadata_offset: moff,
            symbol_table_hash: r.symtab_hash,
            metadata_count: r.meta.len(),
            signature_offset: soff,
            signature_count: r.sig.len(),
            section_lengths_offset: sloff,
            section_lengths_count: r.seclens.len(),
            gc_precompute_offset: gpoff,
            gc_precompute_len: gplen,
            merge_scan_offset: msoff,
            merge_scan_len: mslen,
            patch_offset: pboff,
            patch_len: pblen,
        }
        .encode_at(&mut buf, i)
        .ok_or_else(|| {
            std::io::Error::other("cache entry fields exceed their wire representation")
        })?;
        cache_range_mut(&mut buf, path_cursor, r.path.len())?.copy_from_slice(r.path.as_bytes());
        path_cursor = path_cursor
            .checked_add(r.path.len())
            .ok_or_else(|| std::io::Error::other("cache path cursor overflow"))?;
        let mb: &[u8] = bytemuck::cast_slice(r.meta);
        cache_range_mut(&mut buf, moff, mb.len())?.copy_from_slice(mb);
        let sb: &[u8] = bytemuck::cast_slice(r.sig);
        cache_range_mut(&mut buf, soff, sb.len())?.copy_from_slice(sb);
        let slb: &[u8] = bytemuck::cast_slice(r.seclens);
        cache_range_mut(&mut buf, sloff, slb.len())?.copy_from_slice(slb);
        if let Some(plan) = gc_plan {
            plan.encode_into(cache_range_mut(&mut buf, gpoff, gplen)?)
                .ok_or_else(|| std::io::Error::other("GC cache write diverged from its plan"))?;
        }
        mergescan_plan
            .encode_into(cache_range_mut(&mut buf, msoff, mslen)?)
            .ok_or_else(|| {
                std::io::Error::other("merge-scan cache write diverged from its plan")
            })?;
        if let Some(plan) = patch_plan {
            plan.encode_into(cache_range_mut(&mut buf, pboff, pblen)?)
                .ok_or_else(|| std::io::Error::other("patch cache write diverged from its plan"))?;
        }
    }
    replace_cache_atomically(path, &buf)
}

fn cache_temporary_path(path: &std::path::Path) -> std::path::PathBuf {
    path.with_extension(format!("bald-cache.tmp.{}", std::process::id()))
}

fn replace_cache_atomically(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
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

// ---------------------------------------------------------------------------
// Patch-support fingerprinting (incremental stage 2).
//
// A changed object whose SHAPE is unchanged — identical section table,
// symbol table, string tables, relocation sections, merge/eh-frame/note
// content — and whose byte drift stays outside every relocation window
// can be patched into the existing output: copy the new section bytes
// into their recorded slots and restore the previously-applied bytes over
// each relocation window. With all link-visible state identical, the
// result is byte-identical to a full relink BY CONSTRUCTION: relaxation
// decisions read only window bytes (identical), applied values depend
// only on unchanged state, and non-window bytes are the raw input copy.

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
        write(buf, 4, &self.offsets_bytes.to_le_bytes())?;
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

/// Fuzzing entry (hidden): the on-disk decoders behind the warm-relink
/// cache. The cache is bald's own state, but it lives on disk where torn
/// writes and corruption are facts of life — round 72 pinned "corrupted
/// cache never changes output"; this pins "corrupted cache never panics"
/// at the decoder level, under coverage guidance.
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

    #[test]
    fn encoded_blob_records_the_offset_table_width() {
        static OFFSETS: [u8; 36] = [0; 36];
        static FRAGS: [u8; 20] = [0; 20];
        let secs = [MergeScanSec {
            shndx: bald_input_types::SectionId::from_u32(7),
            nfrags: 1,
            offsets: &OFFSETS,
            frags: &FRAGS,
        }];
        let plan = MergeScanEncodePlan::new(&secs).unwrap();
        let mut short = vec![0; plan.encoded_len() - 1];
        assert!(plan.encode_into(&mut short).is_none());
        let mut blob = vec![0; plan.encoded_len()];
        plan.encode_into(&mut blob).unwrap();
        assert_eq!(u32::from_le_bytes(blob[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(blob[4..8].try_into().unwrap()),
            OFFSETS.len() as u32
        );
    }
}
