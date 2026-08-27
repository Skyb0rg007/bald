use std::mem::size_of;
use std::sync::atomic::Ordering;

use bald_input_cache_fingerprint::{
    Fingerprint, PatchBlobInputs, decode_patch_blob, eh_records, encode_patch_blob, fingerprint,
    patch_blob_len, probe_hash,
};
use bald_input_cache_format::{
    ENTRY_LEN, GcPreParts, HDR_ARGS, HDR_BID_KIND, HDR_BID_LEN, HDR_BID_OFF, HDR_EXE_ID,
    HDR_INCREMENTAL, HDR_LEN, HDR_NOTES_LEN, HDR_NOTES_OFF, HDR_OUT_DEV, HDR_OUT_INO,
    HDR_OUT_MTIME, HDR_OUT_SIZE, HDR_RENAME_ARGS, KEYS_LEN, Key, MAGIC, MergeScanSec, exe_identity,
};
use bald_input_cache_io::{stat_path, write_at};
use bald_input_cache_state::{
    CacheRef, Note, PendingCacheData, Record, append_record_merge_scans, args_identity,
    build_id_record, cache_stale, direct_inputs, fast_relink_committed, incremental_enabled,
    loaded_cache, mark_cache_stale, null_allowed, output_symbol_tables, push_record,
    record_lookup_hit, set_recent_fast_relink_best_effort, set_record_gcpre,
    sync_output_best_effort, take_pending_cache_data,
};
use bald_input_name::current_nh_keys;
use bald_input_types::GsymMeta;

#[inline]
fn ignore_best_effort_io<T>(_result: std::io::Result<T>) {}

/// Record the freshly written output's identity in the cache header. Runs
/// in the teardown child after every successful full link; when persistence
/// is about to rewrite the whole cache this is redundant but harmless.
pub fn finalize_output_best_effort(cache: CacheRef<'_>) {
    if fast_relink_committed(cache) {
        return;
    }
    let Some(session) = cache else {
        return;
    };
    let (cache_path, out) = (session.cache_path(), session.output_path());
    sync_output_best_effort(cache);
    let Some((md, identity)) = stat_path(out) else {
        return;
    };
    if !md.is_file() {
        return;
    }
    let (size, mtime_ns, ino, dev) = identity;
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(cache_path) {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&size.to_le_bytes());
        bytes[8..16].copy_from_slice(&mtime_ns.to_le_bytes());
        bytes[16..24].copy_from_slice(&ino.to_le_bytes());
        bytes[24..32].copy_from_slice(&dev.to_le_bytes());
        ignore_best_effort_io(write_at(&file, &bytes, HDR_OUT_SIZE as u64));
    }
}

pub fn lookup<'link>(
    cache: CacheRef<'link>,
    key: Key<'link>,
    size: u64,
    nsyms: u32,
    first_global: u32,
    strtab_len: u64,
    symtab_hash: u64,
) -> Option<(&'link [GsymMeta], &'link [GsymMeta], &'link [u32])> {
    let loaded = loaded_cache(cache)?;
    let e = loaded.index.get(key.path.as_bytes())?;
    (e.size == size
        && e.mtime_ns == key.mtime_ns
        && e.nsyms == nsyms
        && e.first_global == first_global
        && e.strtab_len == strtab_len
        && e.symtab_hash == symtab_hash
        && e.meta.len() == (nsyms - first_global) as usize)
        .then(|| {
            record_lookup_hit(cache);
            e.validated.store(true, Ordering::Release);
            (e.meta, e.sig, e.seclens)
        })
}

/// The gc-precompute blob for a file that passed every validator during
/// THIS run's parse. The Acquire pairing with lookup's Release makes the
/// blob visible only after the validation that justifies it.
pub fn gcpre<'link>(cache: CacheRef<'link>, path: &str) -> Option<&'link [u8]> {
    let loaded = loaded_cache(cache)?;
    let e = loaded.index.get(path.as_bytes())?;
    (e.validated.load(Ordering::Acquire) && !e.gcpre.is_empty()).then_some(e.gcpre)
}

/// Attach a file's gc-precompute tables to its pending cache record. A
/// miss (freshly computed tables the cache didn't hold) marks the cache
/// stale so the teardown child rewrites it.
pub fn record_gcpre<'link>(
    cache: CacheRef<'link>,
    path: &str,
    parts: GcPreParts<'link>,
    hit: bool,
) {
    if cache.is_none() {
        return;
    }
    if !set_record_gcpre(cache, path, parts) {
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
pub fn mergescan<'link>(cache: CacheRef<'link>, path: &str) -> Option<&'link [u8]> {
    let loaded = loaded_cache(cache)?;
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
pub fn record_mergescan_batch<'link, 'a>(
    cache: CacheRef<'link>,
    entries: impl Iterator<Item = (&'a str, MergeScanSec<'link>, bool)>,
) {
    if cache.is_none() {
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
    pub seclens: &'link [u32],
    pub hit: bool,
}

/// Note a file's table (hit or miss) for the teardown write.
pub fn record<'link>(cache: CacheRef<'link>, input: &ParsedFileRecord<'link>) {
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
    if cache.is_none() {
        return;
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
    );
}

/// Write the cache if anything changed. Runs in the teardown child, after
/// the parent has been released — never on a link's critical path. The cache
/// is an accelerator rather than linker state, so persistence failure is
/// deliberately non-fatal and a stale commit marker forces a future miss.
pub fn persist_best_effort(cache: CacheRef<'_>) {
    ignore_best_effort_io(try_persist(cache));
}

fn try_persist(cache: CacheRef<'_>) -> std::io::Result<()> {
    let Some(session) = cache else {
        return Ok(());
    };
    let path = session.cache_path();
    if fast_relink_committed(cache) {
        // A null link changed nothing; try_null_link already refreshed the
        // output mtime field in place.
        return Ok(());
    }
    // Any full link disarms the repeated-warm route, including a full link
    // whose cache remains structurally reusable and therefore is not
    // rewritten below.
    set_recent_fast_relink_best_effort(cache, false);
    sync_output_best_effort(cache);
    let out_stat = stat_path(session.output_path())
        .filter(|(metadata, _)| metadata.is_file())
        .map(|(_, identity)| identity);
    let (args_hash, rename_args_hash) = args_identity(cache);
    let eff_args = if null_allowed(cache) && out_stat.is_some() {
        args_hash
    } else {
        0
    };
    let eff_rename_args = if eff_args != 0 { rename_args_hash } else { 0 };
    // A rewrite is due when any input changed, or the stored null-path
    // state (args hash, notes) doesn't describe this invocation. Otherwise
    // only the output's identity moved — patch it in place.
    let stored = loaded_cache(cache);
    let needs_rewrite = cache_stale(cache)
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
    } = take_pending_cache_data(cache);
    notes.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    notes.dedup_by(|a, b| a.path == b.path);
    misses.sort_unstable();
    misses.dedup();
    if records.is_empty() && eff_args == 0 {
        return Ok(());
    }
    let count = records.len();
    let incremental = incremental_enabled(cache);
    let (symtab_off, has_dynsym, dynsym_off) = output_symbol_tables(cache);
    let paths_off = HDR_LEN + KEYS_LEN + count * ENTRY_LEN;
    let paths_len: usize = records.iter().map(|r| r.path.len()).sum();
    let mut meta_off = (paths_off + paths_len).next_multiple_of(align_of::<GsymMeta>());
    // Patch-support fingerprints, one per record (None when the object is
    // ineligible: riscv, malformed, or nothing was recorded for it). This
    // hashes every input's bytes again — cheap HERE, in the lingering
    // child, and it is what makes shape-preserving patches provable later.
    let fingerprints: Vec<Option<Fingerprint>> =
        records.iter().map(|r| fingerprint(r.data)).collect();
    let mut entry_meta_offs = Vec::with_capacity(count);
    for (r, fp) in records.iter().zip(&fingerprints) {
        let m = meta_off;
        let sg = m + std::mem::size_of_val(r.meta);
        let sl = sg + std::mem::size_of_val(r.sig);
        let gp = (sl + std::mem::size_of_val(r.seclens)).next_multiple_of(8);
        let gp_len = r.gcpre.map_or(0, |p| p.encoded_len());
        let ms = (gp + gp_len).next_multiple_of(8);
        let ms_len = mergescan_encoded_len(&r.mergescan);
        let pb = (ms + ms_len).next_multiple_of(8);
        let pb_len = fp.as_ref().map_or(0, |f| {
            patch_blob_len(
                f,
                r.jobs.len(),
                r.sym_slots.len(),
                r.dynsym_slots.len(),
                incremental,
            )
        });
        entry_meta_offs.push((m, sg, sl, gp, gp_len, ms, ms_len, pb, pb_len));
        meta_off = (pb + pb_len).next_multiple_of(8);
    }
    let notes_off = meta_off.next_multiple_of(8);
    let direct_inputs = direct_inputs(cache);
    let notes_len = notes_encoded_len(&notes, &misses, &direct_inputs);
    let total = notes_off + notes_len;
    let mut buf = vec![0u8; total];
    buf[..8].copy_from_slice(MAGIC);
    buf[8..12].copy_from_slice(&(ENTRY_LEN as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&(size_of::<GsymMeta>() as u32).to_le_bytes());
    buf[16..24].copy_from_slice(&(count as u64).to_le_bytes());
    buf[24..32].copy_from_slice(&(total as u64).to_le_bytes());
    buf[HDR_ARGS..HDR_ARGS + 8].copy_from_slice(&eff_args.to_le_bytes());
    buf[HDR_RENAME_ARGS..HDR_RENAME_ARGS + 8].copy_from_slice(&eff_rename_args.to_le_bytes());
    let (osz, omt, oino, odev) = out_stat.unwrap_or((0, 0, 0, 0));
    buf[HDR_OUT_SIZE..HDR_OUT_SIZE + 8].copy_from_slice(&osz.to_le_bytes());
    buf[HDR_OUT_MTIME..HDR_OUT_MTIME + 8].copy_from_slice(&omt.to_le_bytes());
    buf[HDR_OUT_INO..HDR_OUT_INO + 8].copy_from_slice(&oino.to_le_bytes());
    buf[HDR_OUT_DEV..HDR_OUT_DEV + 8].copy_from_slice(&odev.to_le_bytes());
    buf[HDR_NOTES_OFF..HDR_NOTES_OFF + 8].copy_from_slice(&(notes_off as u64).to_le_bytes());
    buf[HDR_NOTES_LEN..HDR_NOTES_LEN + 8].copy_from_slice(&(notes_len as u64).to_le_bytes());
    let (build_id_offset, build_id_len, build_id_kind) = build_id_record(cache);
    buf[HDR_BID_OFF..HDR_BID_OFF + 8].copy_from_slice(&build_id_offset.to_le_bytes());
    buf[HDR_EXE_ID..HDR_EXE_ID + 8].copy_from_slice(&exe_identity().to_le_bytes());
    buf[HDR_BID_LEN..HDR_BID_LEN + 4].copy_from_slice(&build_id_len.to_le_bytes());
    buf[HDR_BID_KIND] = build_id_kind;
    buf[HDR_INCREMENTAL] = incremental as u8;
    notes_encode_into(
        &notes,
        &misses,
        &direct_inputs,
        &mut buf[notes_off..notes_off + notes_len],
    );
    // The keys the metas were hashed with (either loaded from the previous
    // cache or this process's fresh random draw).
    for (i, k) in current_nh_keys().iter().enumerate() {
        buf[HDR_LEN + i * 8..HDR_LEN + i * 8 + 8].copy_from_slice(&k.to_le_bytes());
    }
    let mut path_cursor = paths_off;
    for (i, r) in records.iter().enumerate() {
        let e = HDR_LEN + KEYS_LEN + i * ENTRY_LEN;
        buf[e..e + 8].copy_from_slice(&(path_cursor as u64).to_le_bytes());
        buf[e + 8..e + 12].copy_from_slice(&(r.path.len() as u32).to_le_bytes());
        buf[e + 16..e + 24].copy_from_slice(&r.size.to_le_bytes());
        buf[e + 24..e + 32].copy_from_slice(&r.mtime_ns.to_le_bytes());
        buf[e + 32..e + 36].copy_from_slice(&r.nsyms.to_le_bytes());
        buf[e + 36..e + 40].copy_from_slice(&r.first_global.to_le_bytes());
        buf[e + 40..e + 48].copy_from_slice(&r.strtab_len.to_le_bytes());
        buf[e + 56..e + 64].copy_from_slice(&r.symtab_hash.to_le_bytes());
        let (moff, soff, sloff, gpoff, gplen, msoff, mslen, pboff, pblen) = entry_meta_offs[i];
        buf[e + 48..e + 56].copy_from_slice(&(moff as u64).to_le_bytes());
        buf[e + 64..e + 68].copy_from_slice(&(r.meta.len() as u32).to_le_bytes());
        buf[e + 72..e + 80].copy_from_slice(&(soff as u64).to_le_bytes());
        buf[e + 80..e + 84].copy_from_slice(&(r.sig.len() as u32).to_le_bytes());
        buf[e + 88..e + 96].copy_from_slice(&(sloff as u64).to_le_bytes());
        buf[e + 96..e + 100].copy_from_slice(&(r.seclens.len() as u32).to_le_bytes());
        buf[path_cursor..path_cursor + r.path.len()].copy_from_slice(r.path.as_bytes());
        path_cursor += r.path.len();
        let mb: &[u8] = bytemuck::cast_slice(r.meta);
        buf[moff..moff + mb.len()].copy_from_slice(mb);
        let sb: &[u8] = bytemuck::cast_slice(r.sig);
        buf[soff..soff + sb.len()].copy_from_slice(sb);
        let slb: &[u8] = bytemuck::cast_slice(r.seclens);
        buf[sloff..sloff + slb.len()].copy_from_slice(slb);
        buf[e + 104..e + 112].copy_from_slice(&(gpoff as u64).to_le_bytes());
        buf[e + 112..e + 116].copy_from_slice(&(gplen as u32).to_le_bytes());
        if let Some(p) = r.gcpre {
            p.encode_into(&mut buf[gpoff..gpoff + gplen]);
        }
        buf[e + 120..e + 128].copy_from_slice(&(msoff as u64).to_le_bytes());
        buf[e + 128..e + 132].copy_from_slice(&(mslen as u32).to_le_bytes());
        if mslen > 0 {
            mergescan_encode_into(&r.mergescan, &mut buf[msoff..msoff + mslen]);
        }
        buf[e + 136..e + 144].copy_from_slice(&(pboff as u64).to_le_bytes());
        buf[e + 144..e + 148].copy_from_slice(&(pblen as u32).to_le_bytes());
        if pblen > 0 {
            encode_patch_blob(
                &PatchBlobInputs {
                    fingerprint: fingerprints[i].as_ref().unwrap(),
                    jobs: &r.jobs,
                    symtab_slots: &r.sym_slots,
                    dynsym_slots: &r.dynsym_slots,
                    fde_slots: &r.fde_slots,
                    incremental,
                    data: r.data,
                    has_dynsym,
                    symtab_off,
                    dynsym_off,
                },
                &mut buf[pboff..pboff + pblen],
            );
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

/// Notes blob: `u32 nnotes, u32 nmisses, u32 ndirect, u32 pad`, then per note `u32 path_len,
/// u32 pad, u64 size, u64 mtime_ns, u64 content_hash, path bytes,
/// pad-to-8`; per miss `u32 path_len, u32 pad, path bytes, pad-to-8`; then
/// direct input paths in expanded-argv order under that same path record.
/// The content hash lets the null link tolerate mtime-only churn: a file
/// whose stat changed but whose bytes hash the same is the same input.
const NOTE_HDR: usize = 32;
fn notes_encoded_len(notes: &[Note], misses: &[String], direct_inputs: &[&str]) -> usize {
    let mut n = 16usize;
    for note in notes {
        n += NOTE_HDR + note.path.len();
        n = n.next_multiple_of(8);
    }
    for p in misses {
        n += 8 + p.len();
        n = n.next_multiple_of(8);
    }
    for p in direct_inputs {
        n += 8 + p.len();
        n = n.next_multiple_of(8);
    }
    n
}

fn notes_encode_into(notes: &[Note], misses: &[String], direct_inputs: &[&str], buf: &mut [u8]) {
    buf[0..4].copy_from_slice(&(notes.len() as u32).to_le_bytes());
    buf[4..8].copy_from_slice(&(misses.len() as u32).to_le_bytes());
    buf[8..12].copy_from_slice(&(direct_inputs.len() as u32).to_le_bytes());
    let mut off = 16usize;
    for note in notes {
        // Hashing every input here is the whole point of writing the cache
        // in the lingering teardown child: hundreds of MB of archives hash
        // AFTER the parent (and the build system) have been released.
        let chash = probe_hash(note.data);
        buf[off..off + 4].copy_from_slice(&(note.path.len() as u32).to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&note.size.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&note.mtime_ns.to_le_bytes());
        buf[off + 24..off + 32].copy_from_slice(&chash.to_le_bytes());
        off += NOTE_HDR;
        buf[off..off + note.path.len()].copy_from_slice(note.path.as_bytes());
        off = (off + note.path.len()).next_multiple_of(8);
    }
    for p in misses {
        buf[off..off + 4].copy_from_slice(&(p.len() as u32).to_le_bytes());
        off += 8;
        buf[off..off + p.len()].copy_from_slice(p.as_bytes());
        off = (off + p.len()).next_multiple_of(8);
    }
    for p in direct_inputs {
        buf[off..off + 4].copy_from_slice(&(p.len() as u32).to_le_bytes());
        off += 8;
        buf[off..off + p.len()].copy_from_slice(p.as_bytes());
        off = (off + p.len()).next_multiple_of(8);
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
fn mergescan_encoded_len(secs: &[MergeScanSec]) -> usize {
    if secs.is_empty() {
        return 0;
    }
    let mut n = 8;
    for s in secs {
        n += 8 + s.offsets.len();
        n = n.next_multiple_of(8);
        n += s.frags.len();
    }
    n
}

fn mergescan_encode_into(secs: &[MergeScanSec], buf: &mut [u8]) {
    buf[0..4].copy_from_slice(&(secs.len() as u32).to_le_bytes());
    let offsets_bytes = secs.first().map_or(0, |s| s.offsets.len());
    debug_assert!(secs.iter().all(|s| s.offsets.len() == offsets_bytes));
    buf[4..8].copy_from_slice(&(offsets_bytes as u32).to_le_bytes());
    let mut off = 8usize;
    for s in secs {
        buf[off..off + 4].copy_from_slice(&s.shndx.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&s.nfrags.to_le_bytes());
        off += 8;
        buf[off..off + s.offsets.len()].copy_from_slice(s.offsets);
        off = (off + s.offsets.len()).next_multiple_of(8);
        buf[off..off + s.frags.len()].copy_from_slice(s.frags);
        off += s.frags.len();
    }
}

/// Fuzzing entry (hidden): the on-disk decoders behind the warm-relink
/// cache. The cache is bald's own state, but it lives on disk where torn
/// writes and corruption are facts of life — round 72 pinned "corrupted
/// cache never changes output"; this pins "corrupted cache never panics"
/// at the decoder level, under coverage guidance.
#[doc(hidden)]
pub fn fuzz_decoders(data: &'static [u8]) {
    let _ = decode_patch_blob(data);
    let _ = eh_records(data);
    let _ = GcPreParts::decode(data, data.len() % 97, data.len() % 13);
}

#[cfg(test)]
mod mergescan_tests {
    use super::*;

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
            shndx: 7,
            nfrags: 1,
            offsets: &OFFSETS,
            frags: &FRAGS,
        }];
        let mut blob = vec![0; mergescan_encoded_len(&secs)];
        mergescan_encode_into(&secs, &mut blob);
        assert_eq!(u32::from_le_bytes(blob[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(blob[4..8].try_into().unwrap()),
            OFFSETS.len() as u32
        );
    }
}
