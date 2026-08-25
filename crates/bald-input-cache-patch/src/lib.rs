use bald_elf::{
    Arch, R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_NONE, R_AARCH64_PREL16,
    R_AARCH64_PREL32, R_AARCH64_PREL64, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_NONE,
    R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32,
};
use bald_input_cache_fingerprint::{
    Fingerprint, PatchBlobView, decode_patch_blob, fingerprint, sorted_rela_offsets, win_range,
};

fn rd_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn rd_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

/// How one drifted section is patched.
pub enum PatchMode {
    /// Same size: copy the new bytes, restore the previously-applied
    /// output bytes over every window range (section-relative). When the
    /// section is slot-padded, `zero_to` (the slot size) re-zeroes the tail
    /// beyond the copy — an earlier resize patch may have left longer
    /// content there. 0 = no tail to zero.
    Window {
        windows: Vec<(usize, usize)>,
        zero_to: u64,
    },
    /// Small in-place field repairs in the output — st_size in the symtab,
    /// pc_range in the rebuilt .eh_frame — as (absolute output offset,
    /// new value, byte width) triples. Runs alongside the section patches.
    FieldWrites { writes: Vec<(u64, u64, u8)> },
    /// --incremental size drift within the same slot: copy `new_size` new
    /// bytes, zero the slot tail, and transplant each relocation's stored
    /// value from its old output offset to its new one (PC-relative values
    /// shift by the offset delta; absolute values copy verbatim).
    Resize {
        new_size: u64,
        slot: u64,
        /// (old section-relative offset, new offset, relocation semantics)
        transplants: Vec<(u32, u32, PatchReloc)>,
        /// Absolute cache-file range of the stored rela snapshot, and the
        /// NEW rela bytes to write over it on commit (equal length —
        /// enforced by the pairwise check).
        snapshot_file_off: usize,
        new_rela: Vec<u8>,
    },
}

/// Architecture-independent meaning of a relocation value that can be
/// transplanted after its input offset moves. Instruction encodings are
/// deliberately absent: only raw integer ABS/PREL fields reach this enum.
#[derive(Clone, Copy)]
pub enum PatchReloc {
    Abs(u8),
    Pc(u8),
}

impl PatchReloc {
    fn width(self) -> u64 {
        match self {
            PatchReloc::Abs(width) | PatchReloc::Pc(width) => width as u64,
        }
    }
}

/// One drifted section to patch: copy from `data[src_off..]` of the NEW
/// object to output offset `out_off` per `mode`.
pub struct PatchSec {
    pub out_off: u64,
    pub size: u64,
    pub src_off: usize,
    pub mode: PatchMode,
    /// Absolute cache-file offset of this section's stored sechash, and
    /// the new value to store on commit.
    pub sechash_field_off: usize,
    pub new_sechash: u64,
    /// Stored-winhash refresh (resized sections move their windows).
    pub winhash_field_off: usize,
    pub new_winhash: u64,
}

pub struct PatchFile {
    pub path: String,
    pub data: Vec<u8>,
    pub secs: Vec<PatchSec>,
    /// Stored per-symbol-size refreshes: (cache file offset, new value).
    pub symsize_commits: Vec<(usize, u32)>,
    // commit offsets: note mtime/chash, entry mtime.
    pub note_mtime_off: usize,
    pub note_chash_off: usize,
    pub entry_mtime_off: usize,
    pub new_chash: u64,
    /// Metadata proven stable across the parallel object read. Large mapped
    /// commits use it directly instead of re-statting every path serially.
    pub verified_mtime_ns: Option<u64>,
}

pub struct PatchPlan {
    pub files: Vec<PatchFile>,
    /// Build-id descriptor (absolute output offset, length); present only
    /// for content-hash style ids, which must be recomputed after a patch.
    pub build_id: Option<(u64, u32)>,
    pub rename: Option<CacheRenamePlan>,
}

/// Same-length cache-file path replacements for a positional rename hit.
/// The relaxed header is invalidated first and restored last, so a torn
/// update can only force a later full link.
pub struct CacheRenamePlan {
    pub writes: Vec<(usize, String)>,
    pub args_hash: u64,
    pub rename_args_hash: u64,
}

/// One decoded input-note record during the fast-relink sweep.
pub struct CachedPatch<'a> {
    pub patch: &'a [u8],
    pub patch_file_off: usize,
    pub entry_off: usize,
    pub incremental: bool,
}

pub struct PatchCandidate<'a> {
    /// Path stored in the cache, used to locate its patch fingerprint.
    pub cache_path: &'a str,
    /// Path from this invocation, used for stat/read/output patching.
    pub path: &'a str,
    pub renamed: bool,
    pub size: u64,
    pub mtime_ns: u64,
    pub chash: u64,
    /// Absolute cache-file offset of this note's mtime field.
    pub mtime_field_off: usize,
    /// Absolute cache-file offset of this note's path bytes.
    pub path_field_off: usize,
}

/// Cache-file pwrites refreshing the stored per-symbol sizes after a
/// SymSizes patch: (absolute file offset, new value).
fn secs_symsize_commits(
    blob_file_off: usize,
    pb: &PatchBlobView,
    fp: &Fingerprint,
) -> Vec<(usize, u32)> {
    fp.sym_sizes
        .iter()
        .enumerate()
        .filter(|&(k, &sz)| pb.sym_sizes.get(k).is_some_and(|&old| old != sz))
        .map(|(k, &sz)| (blob_file_off + pb.sym_size_off + k * 4, sz))
        .collect()
}

/// Shape-check one changed object against its cached fingerprint and build
/// its patch instructions. None on any shape drift or missing state — the
/// caller falls back to a full link.
pub fn build_patch_file(
    cached: Option<CachedPatch<'_>>,
    c: &PatchCandidate,
    data: Vec<u8>,
    new_chash: u64,
    verified_mtime_ns: Option<u64>,
) -> Option<PatchFile> {
    macro_rules! rej {
        ($($t:tt)*) => {
            if std::env::var_os("BALD_PATCH_DEBUG").is_some() {
                eprintln!("bald-patch-debug [{}]: {}", c.path, format!($($t)*));
            }
        };
    }
    let Some(cached) = cached else {
        rej!("no cache entry");
        return None;
    };
    if cached.patch.is_empty() {
        rej!("no patch blob");
        return None;
    }
    let pb = match decode_patch_blob(cached.patch) {
        Some(p) => p,
        None => {
            rej!("blob decode failed");
            return None;
        }
    };
    let fp = match fingerprint(&data) {
        Some(f) => f,
        None => {
            rej!("fingerprint failed");
            return None;
        }
    };
    if fp.arch != pb.arch {
        rej!("architecture changed {:?} -> {:?}", pb.arch, fp.arch);
        return None;
    }
    if fp.secs.len() != pb.sechash.len() {
        rej!("section count {} != {}", fp.secs.len(), pb.sechash.len());
        return None;
    }
    if fp.shdr_hash != pb.shdr_hash {
        rej!("masked shdr hash mismatch");
        return None;
    }
    if fp.strtab_hash != pb.strtab_hash {
        rej!("strtab hash mismatch");
        return None;
    }
    let patch_blob_file_off = cached.patch_file_off;
    let nsec = fp.secs.len();
    let mut secs = Vec::new();
    let mut symsize_commits: Vec<(usize, u32)> = Vec::new();
    let mut resized: Vec<bool> = vec![false; nsec];
    // Sections whose body drift was approved via ANY patch mode this round
    // (window restore or resize). st_size / FDE pc_range repairs are gated
    // on this: a shrink back to the layout size takes the Window path, yet
    // still moves the symbol size and the FDE's pc_range.
    let mut patched: Vec<bool> = vec![false; nsec];
    let mut deferred_rela: Vec<usize> = Vec::new();
    let mut defer_symtab = false;
    let mut defer_eh = false;
    for (i, sec) in fp.secs.iter().enumerate() {
        let size_drift = sec.size as u32 != pb.sizes[i];
        if sec.sechash == pb.sechash[i] && !size_drift {
            continue;
        }
        rej!(
            "sec {i}: drift (size {} -> {}, winmatch {})",
            pb.sizes[i],
            sec.size,
            sec.winhash == pb.winhash[i]
        );
        // A drifted RELA table is judged by its target's verdict: a
        // resize validates the rela records pairwise (and stores the new
        // snapshot); anything else keeps rela drift fatal.
        if (fp.rela_target[i] as usize) < nsec && !size_drift {
            deferred_rela.push(i);
            continue;
        }
        // A drifted symtab is judged after the section verdicts: st_size
        // is the one field a body edit changes, and only for symbols
        // defined in resized sections.
        if i as u32 == pb.symtab_idx && !size_drift {
            defer_symtab = true;
            continue;
        }
        // Likewise the .eh_frame: a body edit changes only its function's
        // FDE pc_range (the length). Judged after section verdicts.
        if i as u32 == pb.eh_shndx && !size_drift {
            defer_eh = true;
            continue;
        }
        // Drift. Only allowed in eligible sections.
        if pb.flags[i] & 1 == 0 {
            rej!("sec {i}: ineligible drift");
            return None;
        }
        let sechash_field_off = patch_blob_file_off + pb.sechash_off + i * 8;
        let Some(&(out_off, job_size)) = pb.jobs.get(&(i as u32)) else {
            // Not in the output (gc'd or stripped): the drift is
            // irrelevant, but refresh the stored hash on commit. Size
            // drift of an unplaced section never moves the layout.
            secs.push(PatchSec {
                out_off: u64::MAX,
                size: 0,
                src_off: 0,
                mode: PatchMode::Window {
                    windows: Vec::new(),
                    zero_to: 0,
                },
                sechash_field_off,
                new_sechash: sec.sechash,
                winhash_field_off: patch_blob_file_off + pb.sechash_off + (nsec + i) * 8,
                new_winhash: sec.winhash,
            });
            continue;
        };
        if !size_drift && sec.winhash == pb.winhash[i] {
            // Same size AND untouched relocation windows: the stage-2
            // window-restore patch (valid for every relocation type —
            // restored windows carry the relaxation rewrites verbatim).
            if job_size != sec.size as u64 {
                rej!("sec {i}: job size mismatch");
                return None;
            }
            let windows = match sec.rela {
                Some((ro, rn)) => sorted_rela_offsets(&data[ro..ro + rn])
                    .into_iter()
                    .map(|o| win_range(o, sec.size))
                    .collect(),
                None => Vec::new(),
            };
            // A padded section may hold longer content from an earlier
            // resize patch; the copy only covers the layout size, so the
            // slot tail must be re-zeroed to match a scratch link.
            let zero_to = if pb.incremental && cached.incremental && pb.flags[i] & 2 != 0 {
                bald_input_types::incremental_slot_of(job_size)
            } else {
                0
            };
            patched[i] = true;
            secs.push(PatchSec {
                out_off,
                size: job_size,
                src_off: sec.off,
                mode: PatchMode::Window { windows, zero_to },
                sechash_field_off,
                new_sechash: sec.sechash,
                winhash_field_off: patch_blob_file_off + pb.sechash_off + (nsec + i) * 8,
                new_winhash: sec.winhash,
            });
            continue;
        }
        // Size drift, or window drift after an earlier drift patch (the
        // output's relocation positions are the PREVIOUS content's, which
        // the snapshot tracks): the transplant path. Note a same-size edit
        // whose windows moved lands here too — new_size == old layout size
        // is fine, the slot check is then trivially equal.
        // Size drift: sound only under --incremental slack, within the
        // SAME quantized slot (the layout after the section is a function
        // of the slot), with a stored rela snapshot to transplant from,
        // pairwise-identical (info, addend) relocation records, and only
        // context-free relocation types (no GOT/TLS forms, whose stored
        // form depends on relaxation decisions read from source bytes).
        if !pb.incremental || !cached.incremental {
            rej!(
                "sec {i}: size drift without incremental slack (pb {}, hdr {})",
                pb.incremental,
                cached.incremental
            );
            return None;
        }
        // The slot slack only exists where the layout actually padded the
        // section (.text* execinstr); writing or zeroing past a section
        // that sits flush against its neighbor would corrupt the output.
        if pb.flags[i] & 2 == 0 {
            rej!("sec {i}: size drift in an unpadded section");
            return None;
        }
        let old_size = pb.sizes[i] as u64;
        if job_size != old_size
            || bald_input_types::incremental_slot_of(sec.size as u64)
                != bald_input_types::incremental_slot_of(old_size)
        {
            rej!(
                "sec {i}: slot change {}({}) -> {}({})",
                old_size,
                bald_input_types::incremental_slot_of(old_size),
                sec.size,
                bald_input_types::incremental_slot_of(sec.size as u64)
            );
            return None;
        }
        let (snap_off, snap_len) = pb.rela_snap[i];
        if snap_len == 0 && sec.rela.is_some() {
            rej!("sec {i}: no rela snapshot");
            return None;
        }
        let old_rela = &pb.blob[snap_off as usize..(snap_off + snap_len) as usize];
        let new_rela: &[u8] = match sec.rela {
            Some((ro, rn)) => &data[ro..ro + rn],
            None => &[],
        };
        if old_rela.len() != new_rela.len() {
            rej!(
                "sec {i}: rela count changed {} -> {}",
                old_rela.len() / 24,
                new_rela.len() / 24
            );
            return None;
        }
        let mut transplants = Vec::with_capacity(old_rela.len() / 24);
        for (o, n) in old_rela.chunks_exact(24).zip(new_rela.chunks_exact(24)) {
            // r_info and r_addend must match pairwise; r_offset may move.
            if o[8..24] != n[8..24] {
                rej!("sec {i}: rela info/addend drift");
                return None;
            }
            let rtype = rd_u32(o, 8);
            let kind = match (fp.arch, rtype) {
                (Arch::X86_64, R_X86_64_NONE) | (Arch::Aarch64, R_AARCH64_NONE) => continue,
                (Arch::X86_64, R_X86_64_64) => PatchReloc::Abs(8),
                (Arch::X86_64, R_X86_64_32 | R_X86_64_32S) => PatchReloc::Abs(4),
                (Arch::X86_64, R_X86_64_PC32 | R_X86_64_PLT32) => PatchReloc::Pc(4),
                (Arch::X86_64, R_X86_64_PC64) => PatchReloc::Pc(8),
                (Arch::Aarch64, R_AARCH64_ABS64) => PatchReloc::Abs(8),
                (Arch::Aarch64, R_AARCH64_ABS32) => PatchReloc::Abs(4),
                (Arch::Aarch64, R_AARCH64_ABS16) => PatchReloc::Abs(2),
                (Arch::Aarch64, R_AARCH64_PREL64) => PatchReloc::Pc(8),
                (Arch::Aarch64, R_AARCH64_PREL32) => PatchReloc::Pc(4),
                (Arch::Aarch64, R_AARCH64_PREL16) => PatchReloc::Pc(2),
                _ => {
                    rej!(
                        "sec {i}: {:?} reloc type {rtype} not transplantable",
                        fp.arch
                    );
                    return None;
                }
            };
            let old_off = rd_u64(o, 0);
            let new_off = rd_u64(n, 0);
            let width = kind.width();
            // old_off is a position in the PREVIOUS content (which may
            // itself have drifted within the slot via an earlier patch);
            // the slot is the readable bound, not the layout-time size.
            let slot = bald_input_types::incremental_slot_of(old_size);
            if old_off + width > slot || new_off + width > sec.size as u64 {
                rej!("sec {i}: transplant offset out of bounds");
                return None;
            }
            transplants.push((old_off as u32, new_off as u32, kind));
        }
        resized[i] = true;
        patched[i] = true;
        secs.push(PatchSec {
            out_off,
            size: old_size,
            src_off: sec.off,
            mode: PatchMode::Resize {
                new_size: sec.size as u64,
                slot: bald_input_types::incremental_slot_of(old_size),
                transplants,
                snapshot_file_off: patch_blob_file_off + snap_off as usize,
                new_rela: new_rela.to_vec(),
            },
            sechash_field_off,
            new_sechash: sec.sechash,
            winhash_field_off: patch_blob_file_off + pb.sechash_off + (nsec + i) * 8,
            new_winhash: sec.winhash,
        });
    }
    // Deferred rela-table drifts: sound only when the target was approved
    // as a resize (the pairwise check validated the records and the new
    // snapshot replaces the old on commit). Refresh their stored hashes.
    for i in deferred_rela {
        let target = fp.rela_target[i] as usize;
        if !resized[target] {
            rej!("sec {i}: rela drift but target {target} not resized");
            return None;
        }
        secs.push(PatchSec {
            out_off: u64::MAX,
            size: 0,
            src_off: 0,
            mode: PatchMode::Window {
                windows: Vec::new(),
                zero_to: 0,
            },
            sechash_field_off: patch_blob_file_off + pb.sechash_off + i * 8,
            new_sechash: fp.secs[i].sechash,
            winhash_field_off: patch_blob_file_off + pb.sechash_off + (nsec + i) * 8,
            new_winhash: fp.secs[i].winhash,
        });
    }
    if defer_symtab {
        let i = pb.symtab_idx as usize;
        if !pb.incremental
            || fp.masked_symtab_hash != pb.masked_symtab_hash
            || fp.sym_sizes.len() != pb.sym_sizes.len()
        {
            rej!("symtab drift beyond st_size");
            return None;
        }
        let sec = &fp.secs[i];
        let (so, sn) = (sec.off, sec.size);
        let mut writes: Vec<(u64, u64, u8)> = Vec::new();
        for k in 0..fp.sym_sizes.len() {
            if fp.sym_sizes[k] == pb.sym_sizes[k] {
                continue;
            }
            if 24 * (k + 1) > sn {
                return None;
            }
            let e = &data[so + 24 * k..so + 24 * k + 24];
            let st_info = e[4];
            let st_shndx = u16::from_le_bytes([e[6], e[7]]) as usize;
            if st_shndx >= nsec || !patched[st_shndx] {
                rej!("sym {k}: size drift outside a patched section");
                return None;
            }
            let new_size = rd_u64(e, 16);
            if let Some(&slot) = pb.sym_slots.get(&(k as u32)) {
                if pb.out_symtab_off == 0 {
                    rej!("sym {k}: no recorded output symtab");
                    return None;
                }
                writes.push((pb.out_symtab_off + slot as u64 * 24 + 16, new_size, 8));
            }
            // If the symbol was not emitted into the output symtab (stripped
            // or unnamed), there is nothing to repair.
            // An EXPORTED global's size also lives in its dynsym entry.
            // The dynamic writer records a slot for every dynsym entry
            // defined by a regular object symbol, so absence from the map
            // proves the symbol isn't exported — symtab-only is complete.
            if st_info >> 4 != 0
                && pb.has_dynsym
                && let Some(&slot) = pb.dynsym_slots.get(&(k as u32))
            {
                if pb.out_dynsym_off == 0 {
                    rej!("sym {k}: no recorded output dynsym");
                    return None;
                }
                writes.push((pb.out_dynsym_off + slot as u64 * 24 + 16, new_size, 8));
            }
        }
        // Commit the whole new sym-size array (cheap, and keeps every
        // unchanged entry in sync too) via the section-hash mechanism:
        // store per-entry pwrites for the CHANGED ones.
        let mut size_field_writes = secs_symsize_commits(patch_blob_file_off, &pb, &fp);
        secs.push(PatchSec {
            out_off: u64::MAX,
            size: 0,
            src_off: 0,
            mode: PatchMode::FieldWrites { writes },
            sechash_field_off: patch_blob_file_off + pb.sechash_off + i * 8,
            new_sechash: fp.secs[i].sechash,
            winhash_field_off: patch_blob_file_off + pb.sechash_off + (nsec + i) * 8,
            new_winhash: fp.secs[i].winhash,
        });
        symsize_commits.append(&mut size_field_writes);
    }
    if defer_eh {
        let i = pb.eh_shndx as usize;
        let Some(eh) = fp.eh.as_ref() else {
            rej!("eh_frame unparseable");
            return None;
        };
        // The output's FDE bytes are the input's verbatim except the fields
        // the linker writes: the CIE-pointer at record+4 and every
        // relocated field (pc_begin, LSDA pointer). So the repair is a
        // per-FDE window patch — copy the NEW record body, restore the
        // linker-written fields from the old output — which carries
        // pc_range, CFI advance deltas, and any other body drift in one
        // move. Sound iff the record structure (boundaries, CIE bytes) and
        // the relocation records are unchanged, and the restored fields'
        // applied values are position/symbol-derived quantities the stable
        // layout keeps fixed.
        if !pb.incremental
            || eh.shndx != pb.eh_shndx
            || eh.struct_hash != pb.eh_struct_hash
            || eh.fdes.len() != pb.fdes.len()
        {
            rej!("eh_frame structural drift");
            return None;
        }
        let sec = &fp.secs[i];
        // Relocation identity: the .rela.eh_frame section must be
        // byte-identical to the recorded generation (its own sechash is
        // judged here, not in the main loop — RELA sections are deferred).
        if let Some(j) = (0..nsec).find(|&j| fp.rela_target[j] as usize == i)
            && fp.secs[j].sechash != pb.sechash[j]
        {
            rej!("eh_frame rela drift");
            return None;
        }
        // Per-FDE restore windows from the CURRENT relas (verified equal to
        // the old): field offsets are record-relative.
        let mut relas: Vec<(u64, u64)> = Vec::new(); // (r_offset, width)
        if let Some((ro, rn)) = sec.rela {
            for r in data[ro..ro + rn].chunks_exact(24) {
                let rtype = rd_u32(r, 8);
                let width = match (fp.arch, rtype) {
                    (Arch::X86_64, R_X86_64_64 | R_X86_64_PC64) => 8,
                    (Arch::X86_64, R_X86_64_PC32 | R_X86_64_PLT32 | R_X86_64_32 | R_X86_64_32S) => {
                        4
                    }
                    (Arch::Aarch64, R_AARCH64_ABS64 | R_AARCH64_PREL64) => 8,
                    (Arch::Aarch64, R_AARCH64_ABS32 | R_AARCH64_PREL32) => 4,
                    _ => {
                        rej!("eh_frame {:?} reloc type {rtype} unsupported", fp.arch);
                        return None;
                    }
                };
                relas.push((rd_u64(r, 0), width));
            }
        }
        for (k, (nf, of)) in eh.fdes.iter().zip(&pb.fdes).enumerate() {
            if nf.in_off != of.in_off || nf.len != of.len {
                rej!("fde {k}: layout drift");
                return None;
            }
            if of.out_off == u64::MAX {
                continue; // not emitted (function gc'd): nothing to repair
            }
            let (in_off, len) = (nf.in_off as usize, nf.len as usize);
            let mut windows = vec![(4usize, 8usize)]; // CIE pointer
            for &(r_off, width) in &relas {
                let Some(rel) = (r_off as usize).checked_sub(in_off) else {
                    continue;
                };
                if rel >= len {
                    continue;
                }
                if rel + width as usize > len {
                    rej!("fde {k}: reloc crosses record end");
                    return None;
                }
                windows.push((rel, rel + width as usize));
            }
            secs.push(PatchSec {
                out_off: of.out_off,
                size: len as u64,
                src_off: sec.off + in_off,
                mode: PatchMode::Window {
                    windows,
                    zero_to: 0,
                },
                sechash_field_off: patch_blob_file_off + pb.sechash_off + i * 8,
                new_sechash: sec.sechash,
                winhash_field_off: patch_blob_file_off + pb.sechash_off + (nsec + i) * 8,
                new_winhash: sec.winhash,
            });
        }
        // All FDEs skipped (nothing emitted): still refresh the hashes.
        secs.push(PatchSec {
            out_off: u64::MAX,
            size: 0,
            src_off: 0,
            mode: PatchMode::Window {
                windows: Vec::new(),
                zero_to: 0,
            },
            sechash_field_off: patch_blob_file_off + pb.sechash_off + i * 8,
            new_sechash: sec.sechash,
            winhash_field_off: patch_blob_file_off + pb.sechash_off + (nsec + i) * 8,
            new_winhash: sec.winhash,
        });
    }
    Some(PatchFile {
        path: c.path.to_owned(),
        data,
        secs,
        symsize_commits,
        note_mtime_off: c.mtime_field_off,
        note_chash_off: c.mtime_field_off + 8,
        entry_mtime_off: cached.entry_off + 24,
        new_chash,
        verified_mtime_ns,
    })
}
