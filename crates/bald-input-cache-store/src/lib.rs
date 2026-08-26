use std::mem::size_of;
use std::sync::atomic::Ordering;

use bald_input_cache_fingerprint::{
    Fingerprint, PatchBlobInputs, decode_patch_blob, eh_records, encode_patch_blob, fingerprint,
    patch_blob_len, probe_hash,
};
use bald_input_cache_state::*;
use bald_input_name::current_nh_keys;
use bald_input_types::GsymMeta;

/// Record the freshly written output's identity in the cache header. Runs
/// in the teardown child after every successful full link; when `persist`
/// is about to rewrite the whole cache this is redundant but harmless.
pub fn finalize_output() {
    if NULL_HIT.load(Ordering::Relaxed) {
        return;
    }
    let (Some(cache_path), Some(out)) = (WRITE_PATH.get(), OUTPUT_PATH.get()) else {
        return;
    };
    sync_output();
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
        let _ = write_at(&file, &bytes, HDR_OUT_SIZE as u64);
    }
}

pub fn lookup(
    key: Key,
    size: u64,
    nsyms: u32,
    first_global: u32,
    strtab_len: u64,
    symtab_hash: u64,
) -> Option<(&'static [GsymMeta], &'static [GsymMeta], &'static [u32])> {
    let loaded = LOADED.get()?.as_ref()?;
    let e = loaded.index.get(key.path.as_bytes())?;
    (e.size == size
        && e.mtime_ns == key.mtime_ns
        && e.nsyms == nsyms
        && e.first_global == first_global
        && e.strtab_len == strtab_len
        && e.symtab_hash == symtab_hash
        && e.meta.len() == (nsyms - first_global) as usize)
        .then(|| {
            LOOKUP_HIT.fetch_add(1, Ordering::Relaxed);
            e.validated.store(true, Ordering::Release);
            (e.meta, e.sig, e.seclens)
        })
}

/// The gc-precompute blob for a file that passed every validator during
/// THIS run's parse. The Acquire pairing with lookup's Release makes the
/// blob visible only after the validation that justifies it.
pub fn gcpre(path: &str) -> Option<&'static [u8]> {
    let loaded = LOADED.get()?.as_ref()?;
    let e = loaded.index.get(path.as_bytes())?;
    (e.validated.load(Ordering::Acquire) && !e.gcpre.is_empty()).then_some(e.gcpre)
}

/// Attach a file's gc-precompute tables to its pending cache record. A
/// miss (freshly computed tables the cache didn't hold) marks the cache
/// stale so the teardown child rewrites it.
pub fn record_gcpre(path: &str, parts: GcPreParts, hit: bool) {
    if !enabled() {
        return;
    }
    let Some(&i) = record_idx()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
    else {
        // Not a cacheable file (archive member, DSO): no record, and no
        // staleness signal — a miss here recurs every link by design.
        return;
    };
    if !hit {
        ANY_MISS.store(true, Ordering::Relaxed);
    }
    RECORDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())[i]
        .gcpre = Some(parts);
}

/// The merge-fragment scan blob for a file that passed every validator
/// during THIS run's parse (same gate as the gc tables).
pub fn mergescan(path: &str) -> Option<&'static [u8]> {
    let loaded = LOADED.get()?.as_ref()?;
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
pub fn record_mergescan_batch<'a>(entries: impl Iterator<Item = (&'a str, MergeScanSec, bool)>) {
    if !enabled() {
        return;
    }
    let idx = record_idx()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut recs = RECORDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut any_miss = false;
    for (path, sec, hit) in entries {
        let Some(&i) = idx.get(path) else { continue };
        any_miss |= !hit;
        recs[i].mergescan.push(sec);
    }
    if any_miss {
        ANY_MISS.store(true, Ordering::Relaxed);
    }
}

/// One parsed file's validated cache tables and identity.
pub struct ParsedFileRecord {
    pub key: Key,
    pub data: &'static [u8],
    pub nsyms: u32,
    pub first_global: u32,
    pub strtab_len: u64,
    pub symtab_hash: u64,
    pub meta: &'static [GsymMeta],
    pub sig: &'static [GsymMeta],
    pub seclens: &'static [u32],
    pub hit: bool,
}

/// Note a file's table (hit or miss) for the teardown write.
pub fn record(input: &ParsedFileRecord) {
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
    if !enabled() {
        return;
    }
    if !hit {
        ANY_MISS.store(true, Ordering::Relaxed);
    }
    let mut records = RECORDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    records.push(Record {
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
    });
    let idx = records.len() - 1;
    drop(records);
    record_idx()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key.path, idx);
}

/// Write the cache if anything changed. Runs in the teardown child, after
/// the parent has been released — never on a link's critical path. All
/// I/O errors are swallowed: the cache is an accelerator, not state.
pub fn persist() {
    let Some(path) = WRITE_PATH.get() else { return };
    if NULL_HIT.load(Ordering::Relaxed) {
        // A null link changed nothing; try_null_link already refreshed the
        // output mtime field in place.
        return;
    }
    // Any full link disarms the repeated-warm route, including a full link
    // whose cache remains structurally reusable and therefore is not
    // rewritten below.
    set_recent_fast_relink(false);
    sync_output();
    let out_stat = OUTPUT_PATH
        .get()
        .and_then(|o| stat_path(o))
        .filter(|(metadata, _)| metadata.is_file())
        .map(|(_, identity)| identity);
    let eff_args = if NULL_OK.load(Ordering::Relaxed) && out_stat.is_some() {
        ARGS_HASH.load(Ordering::Relaxed)
    } else {
        0
    };
    let eff_rename_args = if eff_args != 0 {
        RENAME_ARGS_HASH.load(Ordering::Relaxed)
    } else {
        0
    };
    // A rewrite is due when any input changed, or the stored null-path
    // state (args hash, notes) doesn't describe this invocation. Otherwise
    // only the output's identity moved — patch it in place.
    let stored = LOADED.get().and_then(|o| o.as_ref());
    let needs_rewrite = ANY_MISS.load(Ordering::Relaxed)
        || stored.is_none_or(|l| l.args_hash != eff_args || (l.notes.is_empty() && eff_args != 0));
    if !needs_rewrite {
        // Nothing structural changed; finalize_output (called by teardown
        // right after) re-stamps the output identity in place.
        return;
    }
    let records = std::mem::take(
        &mut *RECORDS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    record_idx()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    let mut notes = std::mem::take(
        &mut *NOTES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    notes.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    notes.dedup_by(|a, b| a.path == b.path);
    let mut misses = std::mem::take(
        &mut *MISSES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    misses.sort_unstable();
    misses.dedup();
    if records.is_empty() && eff_args == 0 {
        return;
    }
    let count = records.len();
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
                INCREMENTAL.load(Ordering::Relaxed),
            )
        });
        entry_meta_offs.push((m, sg, sl, gp, gp_len, ms, ms_len, pb, pb_len));
        meta_off = (pb + pb_len).next_multiple_of(8);
    }
    let notes_off = meta_off.next_multiple_of(8);
    let direct_inputs = DIRECT_INPUTS.get().map(Vec::as_slice).unwrap_or(&[]);
    let notes_len = notes_encoded_len(&notes, &misses, direct_inputs);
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
    buf[HDR_BID_OFF..HDR_BID_OFF + 8]
        .copy_from_slice(&BID_OFF.load(Ordering::Relaxed).to_le_bytes());
    buf[HDR_EXE_ID..HDR_EXE_ID + 8].copy_from_slice(&exe_identity().to_le_bytes());
    buf[HDR_BID_LEN..HDR_BID_LEN + 4]
        .copy_from_slice(&BID_LEN.load(Ordering::Relaxed).to_le_bytes());
    buf[HDR_BID_KIND] = BID_KIND.load(Ordering::Relaxed);
    buf[HDR_INCREMENTAL] = INCREMENTAL.load(Ordering::Relaxed) as u8;
    notes_encode_into(
        &notes,
        &misses,
        direct_inputs,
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
                    incremental: INCREMENTAL.load(Ordering::Relaxed),
                    data: r.data,
                    has_dynsym: HAS_DYNSYM.load(Ordering::Relaxed),
                    symtab_off: SYMTAB_OFF.load(Ordering::Relaxed),
                    dynsym_off: DYNSYM_OFF.load(Ordering::Relaxed),
                },
                &mut buf[pboff..pboff + pblen],
            );
        }
    }
    let tmp = path.with_extension(format!("bald-cache.tmp.{}", std::process::id()));
    if std::fs::write(&tmp, &buf).is_ok() && std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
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
