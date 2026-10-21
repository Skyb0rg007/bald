//! Patch changed objects into an existing output.
//!
//! A changed object whose shape is unchanged — identical section table,
//! symbol table, string tables, relocation sections, merge/eh-frame/note
//! content — and whose byte drift stays outside every relocation window can
//! be patched into the existing output: copy the new section bytes into
//! their recorded slots and restore the previously-applied bytes over each
//! relocation window. With all link-visible state identical, the result is
//! byte-identical to a full relink by construction: relaxation decisions
//! read only window bytes (identical), applied values depend only on
//! unchanged state, and non-window bytes are the raw input copy.

use bald_binary_read::{read_u32_le as rd_u32, read_u64_le as rd_u64};
use bald_elf_types::{
    Arch, R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_NONE, R_AARCH64_PREL16,
    R_AARCH64_PREL32, R_AARCH64_PREL64, R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_NONE,
    R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_PLT32,
};
use bald_input_cache_fingerprint::{PatchBlobView, decode_patch_blob};
use bald_input_fingerprint::relocation_windows;
use bald_input_fingerprint::{Fingerprint, SectionCheck, aggregate_hash, fingerprint};
use bald_input_patch_compare::matches_output;
use bald_input_patch_spans::{GapCopy, PatchWindow, gap_copies, merged_windows};
use bald_input_types::{SectionId, SymbolId, incremental_slot_of};

/// How one drifted section is patched.
pub enum PatchMode {
    /// Same size: copy the new bytes, restore the previously-applied
    /// output bytes over every window range (section-relative). `zero_to`
    /// optionally refills the tail; ordinary body patches preserve it.
    Window {
        windows: Vec<PatchWindow>,
        zero_to: u64,
    },
    /// Same size in a section relaxation shrank: copy each span of new
    /// bytes outside the windows to where the deletions put it. Every
    /// deleted byte lies in a window, and the output's window bytes are
    /// already the ones a full relink writes, so they stay. `zero_to` as for
    /// `Window`.
    Gaps { copies: Vec<GapCopy>, zero_to: u64 },
    /// Small in-place field repairs in the output — st_size in the symtab,
    /// pc_range in the rebuilt .eh_frame. Runs alongside the section patches.
    FieldWrites { writes: Vec<FieldWrite> },
    /// --incremental size drift within the same slot: copy `new_size` new
    /// bytes, zero the slot tail, and transplant each relocation's stored
    /// value from its old output offset to its new one (PC-relative values
    /// shift by the offset delta; absolute values copy verbatim).
    Resize {
        new_size: u64,
        slot: u64,
        transplants: Vec<RelocTransplant>,
        /// Absolute cache-file range of the stored rela snapshot, and the
        /// NEW rela bytes to write over it on commit (equal length —
        /// enforced by the pairwise check).
        snapshot_file_off: usize,
        new_rela: Vec<u8>,
    },
}

/// Section writes use their existing context bounds; symbol names require
/// the explicit non-allocated symbol-string-table contract.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FieldTarget {
    Section,
    SymbolName,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FieldWrite {
    pub output_offset: u64,
    pub value: u64,
    pub width: u8,
    pub target: FieldTarget,
}

const _: [(); std::mem::size_of::<(u64, u64, u8)>()] = [(); std::mem::size_of::<FieldWrite>()];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RelocTransplant {
    pub old_offset: u32,
    pub new_offset: u32,
    pub reloc: PatchReloc,
}

const _: [(); std::mem::size_of::<(u32, u32, PatchReloc)>()] =
    [(); std::mem::size_of::<RelocTransplant>()];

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
    pub out_off: Option<u64>,
    pub size: u64,
    pub src_off: usize,
    pub mode: PatchMode,
    /// Absolute cache-file offset of this section's stored sechash, and
    /// the new value to store on commit; `None` for a section compared with
    /// the output, which stores no hash.
    pub sechash_field_off: Option<usize>,
    pub new_sechash: u64,
    /// Stored-winhash refresh (resized sections move their windows); `None`
    /// for a section without relocations, whose window hash stays zero.
    pub winhash_field_off: Option<usize>,
    pub new_winhash: u64,
}

impl PatchSec {
    /// Refresh a section's stored hashes without writing to the output.
    fn refresh_only(
        sechash_field_off: Option<usize>,
        new_sechash: u64,
        winhash_field_off: Option<usize>,
        new_winhash: u64,
    ) -> Self {
        Self {
            out_off: None,
            size: 0,
            src_off: 0,
            mode: PatchMode::Window {
                windows: Vec::new(),
                zero_to: 0,
            },
            sechash_field_off,
            new_sechash,
            winhash_field_off,
            new_winhash,
        }
    }
}

pub struct PatchFile {
    pub protected_tails: Vec<bald_input_patch_spans::ProtectedTail>,
    /// Numeric-equivalent routes awaiting authoritative target proof.
    pub route_changes: Vec<bald_elf_incr_route::Change>,
    pub member_drifts: Option<Box<[bald_elf_drift::Member]>>,
    /// The current jump graph or its discovery gate changed.
    pub branches_changed: bool,
    pub symbol_sizes_changed: bool,
    pub path: String,
    pub data: Vec<u8>,
    pub input_size: u64,
    pub secs: Vec<PatchSec>,
    /// Every section whose bytes or size drifted, placed in the output or not.
    pub drifted: Vec<SectionId>,
    /// Stored section and symbol size refreshes.
    pub symsize_commits: Vec<SymbolSizeCommit>,
    // Semantic cache-field offsets supplied by the wire-format decoder.
    pub note_size_off: usize,
    pub note_mtime_off: usize,
    pub note_chash_off: usize,
    pub entry_mtime_off: usize,
    pub new_chash: u64,
    /// The patch blob's checksum once the commit's writes land in it.
    pub new_patch_check: u32,
    /// Checksums and packed header words to publish with the input transaction.
    pub additional_checks: Vec<(usize, u32)>,
    /// Metadata proven stable across the parallel object read. Large mapped
    /// commits use it directly instead of re-statting every path serially.
    pub verified_time: Option<bald_input_name::NoteTime>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SymbolSizeCommit {
    pub cache_offset: usize,
    pub size: u32,
}

const _: [(); std::mem::size_of::<(usize, u32)>()] = [(); std::mem::size_of::<SymbolSizeCommit>()];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BuildIdDescriptor {
    pub output_offset: u64,
    pub len: u32,
}

const _: [(); std::mem::size_of::<(u64, u32)>()] = [(); std::mem::size_of::<BuildIdDescriptor>()];

/// The DWARF sections `.gdb_index` is built from, without `.debug_`.
const GDB_INDEX_SOURCES: [&[u8]; 8] = [
    b"info",
    b"abbrev",
    b"ranges",
    b"rnglists",
    b"addr",
    b"types",
    b"gnu_pubnames",
    b"gnu_pubtypes",
];

/// Output sections consumed by the DWARF address and public-name index.
pub fn is_gdb_index_source(name: &[u8]) -> bool {
    name.strip_prefix(b".debug_")
        .or_else(|| name.strip_prefix(b".zdebug_"))
        .is_some_and(|base| GDB_INDEX_SOURCES.contains(&base))
}

impl PatchFile {
    /// Option-specific facts are needed only by the corresponding ELF guard.
    /// Ordinary edits and every null link avoid classification entirely.
    pub fn facts(&self) -> bald_elf_drift::Facts {
        let Some(members) = self.member_drifts.as_deref() else {
            return bald_elf_drift::Facts::classify(&self.data, &self.drifted);
        };
        let mut facts = bald_elf_drift::Facts::default();
        for member in members {
            let Some(data) = self.data.get(member.data.clone()) else {
                return bald_elf_drift::Facts::unknown();
            };
            facts.merge(bald_elf_drift::Facts::classify(data, &member.sections));
        }
        facts
    }

    /// Preserve file selectors and section ids for every changed archive member.
    fn drifts(&self, matches: impl Fn(&str, &[u8], u64) -> bool) -> bool {
        match self.member_drifts.as_deref() {
            Some(members) => members.iter().any(|member| {
                self.data.get(member.data.clone()).is_none_or(|data| {
                    bald_elf_drift::matches(data, &member.sections, |name, flags| {
                        matches(&member.path, name, flags)
                    })
                })
            }),
            None => bald_elf_drift::matches(&self.data, &self.drifted, |name, flags| {
                matches(&self.path, name, flags)
            }),
        }
    }
}

pub struct PatchPlan {
    /// Pre-transformation code bytes needed by relocation-window restoration.
    pub originals: Vec<FieldWrite>,
    /// Proven instruction repairs applied after native copies and relocations.
    pub repairs: Vec<FieldWrite>,
    /// Code transformations applied after copying and before the build-id.
    pub code_rewrites: Vec<std::sync::Arc<bald_code_rewrite::LandingPads>>,
    pub files: Vec<PatchFile>,
    /// Present only for content-hash style ids, which must be recomputed
    /// after a patch.
    pub build_id: Option<BuildIdDescriptor>,
}

impl PatchPlan {
    /// Whether applying the plan would leave `.gdb_index` stale. A patch
    /// keeps layout and symbols, so with the index's source sections
    /// unchanged the output's index is still exact.
    pub fn changes_gdb_index_sources(&self, is_source: impl Fn(&str, &[u8], u64) -> bool) -> bool {
        self.files.iter().any(|file| file.drifts(&is_source))
    }

    /// Whether the plan changes a DWARF section. Compressed output sections
    /// are written from blobs rather than copy jobs, so a patch would leave
    /// them stale.
    pub fn changes_debug_sections(&self) -> bool {
        self.files.iter().any(|file| file.facts().debug())
    }

    /// Whether the plan resizes a section in its slot, which moves the
    /// relocations past the resize that `--emit-relocs` wrote out.
    pub fn resizes(&self) -> bool {
        (self.files.iter().flat_map(|file| &file.secs))
            .any(|section| matches!(section.mode, PatchMode::Resize { .. }))
    }
}

/// One decoded input-note record during the fast-relink sweep.
pub struct CachedPatch<'a> {
    pub patch: &'a [u8],
    pub patch_file_off: usize,
    pub entry_mtime_off: usize,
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
    /// Absolute cache-file offset of this note's size field.
    pub size_field_off: usize,
    /// Absolute cache-file offset of this note's mtime field.
    pub mtime_field_off: usize,
    /// Absolute cache-file offset of this note's content-hash field.
    pub chash_field_off: usize,
    /// Absolute cache-file offset of this note's path bytes.
    pub path_field_off: usize,
}

/// Cache-file pwrites refreshing the stored per-symbol sizes after a
/// SymSizes patch: (absolute file offset, new value).
fn secs_symsize_commits(
    blob_file_off: usize,
    pb: &PatchBlobView,
    fp: &Fingerprint,
) -> Option<Vec<SymbolSizeCommit>> {
    fp.sym_sizes
        .iter()
        .enumerate()
        .filter(|&(k, &sz)| pb.sym_sizes.get(k).is_some_and(|&old| old != sz))
        .map(|(k, &size)| {
            let symbol = SymbolId::from_usize_unchecked(k);
            Some(SymbolSizeCommit {
                cache_offset: blob_file_off + pb.symbol_size_field_offset(symbol)?,
                size,
            })
        })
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
    verified_time: Option<bald_input_name::NoteTime>,
    output: &[u8],
) -> Option<PatchFile> {
    let cached = cached?;
    if cached.patch.is_empty() {
        return None;
    }
    let pb = decode_patch_blob(cached.patch)?;
    let fp = fingerprint(&data)?;
    if fp.arch != pb.arch
        || fp.secs.len() != pb.sechash.len()
        || fp.shdr_hash != pb.shdr_hash
        || fp.strtab_hash != pb.strtab_hash
    {
        return None;
    }
    let mut additional_checks = Vec::new();
    let mut protected_tails = Vec::new();
    // Any change to an aggregated (ineligible) section is fatal.
    let aggregated = |i| pb.check(SectionId::from_usize_unchecked(i)) == SectionCheck::Aggregate;
    if aggregate_hash(&fp.secs, aggregated) != pb.aggregate_hash {
        return None;
    }
    let patch_blob_file_off = cached.patch_file_off;
    let nsec = fp.secs.len();
    let mut route_changes = Vec::new();
    let mut secs = Vec::new();
    let mut drifted = Vec::new();
    // Stored section and symbol sizes to refresh on commit.
    let mut symsize_commits = Vec::new();
    let mut symbol_sizes_changed = false;
    let mut resized: Vec<bool> = vec![false; nsec];
    // Sections whose body drift was approved via ANY patch mode this round
    // (window restore or resize). st_size / FDE pc_range repairs are gated
    // on this: approved body drift may change symbol sizes and FDE ranges.
    let mut patched: Vec<bool> = vec![false; nsec];
    let mut deferred_rela: Vec<usize> = Vec::new();
    let mut defer_symtab = false;
    let mut defer_eh = false;
    let mut next_size_field = pb.section_sizes_offset();
    for (i, sec) in fp.secs.iter().enumerate() {
        let section = SectionId::from_usize_unchecked(i);
        let check = pb.check(section);
        let size_field = next_size_field;
        if matches!(check, SectionCheck::Hashed | SectionCheck::Output) {
            next_size_field += 4;
        }
        let size_drift = sec.body.len as u32 != pb.sizes[i];
        let unchanged = match check {
            // Checked as a whole before this loop, or irrelevant.
            SectionCheck::Aggregate | SectionCheck::Ignored => true,
            SectionCheck::Output => {
                !size_drift
                    && sec.winhash == pb.winhash[i]
                    && matches_output(
                        fp.arch,
                        sec,
                        &data,
                        pb.jobs.get(&section),
                        pb.deletions.get(&section),
                        output,
                    )
            }
            SectionCheck::Hashed => sec.sechash == pb.sechash[i] && !size_drift,
        };
        if unchanged {
            continue;
        }
        drifted.push(section);
        // A drifted RELA table is judged by its target's verdict: a
        // resize validates the rela records pairwise (and stores the new
        // snapshot); anything else keeps rela drift fatal.
        if fp.rela_target[i].is_some() && !size_drift {
            deferred_rela.push(i);
            continue;
        }
        // A drifted symtab is judged after the section verdicts: st_size
        // is the one field a body edit changes, and only for symbols
        // defined in resized sections.
        if Some(section) == pb.symtab_idx && !size_drift {
            defer_symtab = true;
            continue;
        }
        // Likewise the .eh_frame: a body edit changes only its function's
        // FDE pc_range (the length). Judged after section verdicts.
        if Some(section) == pb.eh_shndx && !size_drift {
            defer_eh = true;
            continue;
        }
        // Drift. Only allowed in eligible sections.
        if pb.flags[i] & 1 == 0 {
            return None;
        }
        let hash_fields = pb.hash_field_offsets(section)?;
        let sechash_field_off = hash_fields
            .section
            .map(|offset| patch_blob_file_off + offset);
        let winhash_field_off = hash_fields
            .relocation_window
            .map(|offset| patch_blob_file_off + offset);
        let Some(&(out_off, job_size)) = pb.jobs.get(&section) else {
            // Not in the output (gc'd or stripped): the drift is
            // irrelevant, but refresh the stored hash on commit. Size
            // drift of an unplaced section never moves the layout.
            secs.push(PatchSec::refresh_only(
                sechash_field_off,
                sec.sechash,
                winhash_field_off,
                sec.winhash,
            ));
            continue;
        };
        if !size_drift && sec.winhash == pb.winhash[i] {
            // Same size AND untouched relocation windows: the stage-2
            // window-restore patch (valid for every relocation type —
            // restored windows carry the relaxation rewrites verbatim).
            if let Some(deletions) = pb.deletions.get(&section) {
                // Relaxation decides from relocations and addresses alone,
                // both unchanged, so it deletes the same ranges again.
                let windows = merged_windows(relocation_windows(
                    fp.arch,
                    sec.rela.as_ref()?.bytes(&data)?,
                    sec.body.len,
                    sec.alloc,
                )?);
                let removed: u64 = deletions.iter().map(|&(_, count)| u64::from(count)).sum();
                if job_size != (sec.body.len as u64).checked_sub(removed)? {
                    return None;
                }
                patched[i] = true;
                secs.push(PatchSec {
                    out_off: Some(out_off),
                    size: job_size,
                    src_off: sec.body.offset,
                    mode: PatchMode::Gaps {
                        copies: gap_copies(&windows, deletions, sec.body.len)?,
                        zero_to: 0,
                    },
                    sechash_field_off,
                    new_sechash: sec.sechash,
                    winhash_field_off,
                    new_winhash: sec.winhash,
                });
                continue;
            }
            if job_size != sec.body.len as u64
                && !(pb.incremental
                    && cached.incremental
                    && pb.flags[i] & (2 | 64) == 2
                    && incremental_slot_of(job_size) == incremental_slot_of(sec.body.len as u64))
            {
                return None;
            }
            let windows = match &sec.rela {
                Some(rela) => merged_windows(relocation_windows(
                    fp.arch,
                    rela.bytes(&data)?,
                    sec.body.len,
                    sec.alloc,
                )?),
                None => Vec::new(),
            };
            // Same-size copies leave the tail intact: it may contain a
            // veneer. A preceding resize already refilled its own tail;
            // recorded sizes track it, so a shrink takes the resize path.
            patched[i] = true;
            secs.push(PatchSec {
                out_off: Some(out_off),
                size: sec.body.len as u64,
                src_off: sec.body.offset,
                mode: PatchMode::Window {
                    windows,
                    zero_to: 0,
                },
                sechash_field_off,
                new_sechash: sec.sechash,
                winhash_field_off,
                new_winhash: sec.winhash,
            });
            continue;
        }
        // Size drift, or window drift after an earlier drift patch (the
        // output's relocation positions are the PREVIOUS content's, which
        // the snapshot tracks): the transplant path. A same-size edit whose
        // windows moved lands here too; the slot check is then trivially equal.
        // Sound only under --incremental slack, within the
        // SAME quantized slot (the layout after the section is a function
        // of the slot), with a stored rela snapshot to transplant from,
        // pairwise-identical (info, addend) relocation records, and only
        // context-free relocation types (no GOT/TLS forms, whose stored
        // form depends on relaxation decisions read from source bytes).
        if !pb.incremental || !cached.incremental {
            return None;
        }
        // The slot slack only exists where the layout actually padded the
        // section (.text* execinstr); writing or zeroing past a section
        // that sits flush against its neighbor would corrupt the output.
        // Bit 6 marks layout deletions, whose bytes cannot be transplanted.
        if pb.flags[i] & (2 | 64) != 2 {
            return None;
        }
        let old_size = pb.sizes[i] as u64;
        // old relocation offsets are positions in the PREVIOUS content
        // (which may itself have drifted within the slot via an earlier
        // patch); the slot is the readable bound, not the layout-time size.
        let slot = incremental_slot_of(old_size);
        // A thunk can occupy nominal slot slack. A resize would overwrite it
        // or leave it at an address a cold link moves: only reuse plain fill.
        let tail_at = usize::try_from(out_off.checked_add(old_size)?).ok()?;
        let tail_end = usize::try_from(out_off.checked_add(slot)?).ok()?;
        let tail = output.get(tail_at..tail_end)?;
        let mut small = [0; 256];
        let mut large = Vec::new();
        let fill = if tail.len() <= small.len() {
            &mut small[..tail.len()]
        } else {
            large.resize(tail.len(), 0);
            &mut large
        };
        bald_elf_code_fill::code_fill(fp.arch, fill, tail_at as u64);
        if tail != fill {
            protected_tails.push(bald_input_patch_spans::ProtectedTail {
                section,
                offset: out_off,
                size: old_size,
                capacity: slot,
            });
        }
        if incremental_slot_of(job_size) != slot || incremental_slot_of(sec.body.len as u64) != slot
        {
            return None;
        }
        let snapshot = pb.relocation_snapshot(section)?;
        if snapshot.bytes.is_empty() && sec.rela.is_some() {
            return None;
        }
        let old_rela = snapshot.bytes;
        let new_rela: &[u8] = match &sec.rela {
            Some(rela) => rela.bytes(&data)?,
            None => &[],
        };
        if old_rela.len() != new_rela.len() {
            return None;
        }
        let mut transplants = Vec::with_capacity(old_rela.len() / 24);
        for (ordinal, (o, n)) in old_rela
            .as_chunks::<24>()
            .0
            .iter()
            .zip(new_rela.as_chunks::<24>().0)
            .enumerate()
        {
            // r_info and r_addend must match pairwise; r_offset may move.
            if o[8..24] != n[8..24] {
                if !bald_elf_incr_route::equivalent(fp.arch, o, n) {
                    return None;
                }
                route_changes.push(bald_elf_incr_route::Change {
                    blob_offset: patch_blob_file_off,
                    section: i as u32,
                    ordinal: u32::try_from(ordinal).ok()?,
                });
            }
            let rtype = rd_u32(o, 8)?;
            // riscv64 admits no R_RISCV_RELAX or R_RISCV_ALIGN here: moved,
            // they could relax where the old content did not.
            let kind = match (fp.arch, rtype) {
                (Arch::X86_64, R_X86_64_NONE)
                | (Arch::Aarch64, R_AARCH64_NONE)
                | (Arch::Riscv64, R_RISCV_NONE) => continue,
                (Arch::Riscv64, R_RISCV_64) => PatchReloc::Abs(8),
                (Arch::Riscv64, R_RISCV_32) => PatchReloc::Abs(4),
                (Arch::Riscv64, R_RISCV_32_PCREL) => PatchReloc::Pc(4),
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
                _ => return None,
            };
            let old_off = rd_u64(o, 0)?;
            let new_off = rd_u64(n, 0)?;
            let width = kind.width();
            if old_off.checked_add(width)? > slot
                || new_off.checked_add(width)? > sec.body.len as u64
            {
                return None;
            }
            transplants.push(RelocTransplant {
                old_offset: u32::try_from(old_off).ok()?,
                new_offset: u32::try_from(new_off).ok()?,
                reloc: kind,
            });
        }
        if !bald_input_cache_fingerprint::fields::independent(
            transplants
                .iter()
                .map(|t| (u64::from(t.old_offset), t.reloc.width())),
        ) || !bald_input_cache_fingerprint::fields::independent(
            transplants
                .iter()
                .map(|t| (u64::from(t.new_offset), t.reloc.width())),
        ) {
            return None;
        }
        symsize_commits.push(SymbolSizeCommit {
            cache_offset: patch_blob_file_off + size_field,
            size: sec.body.len as u32,
        });
        resized[i] = true;
        patched[i] = true;
        secs.push(PatchSec {
            out_off: Some(out_off),
            size: old_size,
            src_off: sec.body.offset,
            mode: PatchMode::Resize {
                new_size: sec.body.len as u64,
                slot,
                transplants,
                snapshot_file_off: patch_blob_file_off + snapshot.offset,
                new_rela: new_rela.to_vec(),
            },
            sechash_field_off,
            new_sechash: sec.sechash,
            winhash_field_off,
            new_winhash: sec.winhash,
        });
    }
    // Deferred rela-table drifts: sound only when the target was approved
    // as a resize (the pairwise check validated the records and the new
    // snapshot replaces the old on commit). Refresh their stored hashes.
    for i in deferred_rela {
        let section = SectionId::from_usize_unchecked(i);
        let target = fp.rela_target[i]?.index();
        if !resized[target] {
            let id = SectionId::from_usize_unchecked(target);
            let sec = &fp.secs[target];
            if !pb.incremental
                || !cached.incremental
                || sec.body.len as u64 != u64::from(pb.sizes[target])
                || sec.winhash != pb.winhash[target]
                || pb.deletions.contains_key(&id)
                || pb
                    .jobs
                    .get(&id)
                    .is_none_or(|&(_, size)| size != sec.body.len as u64)
            {
                return None;
            }
            // Fixed coordinates and identical scalar windows need no slot
            // slack: this path changes only relocation metadata, including
            // data fields that materialize an indirect target address.
            let snapshot = pb.relocation_snapshot(id)?;
            let new = sec.rela.as_ref()?.bytes(&data)?;
            for change in bald_elf_incr_route::scalar_changes(fp.arch, snapshot.bytes, new)? {
                let ordinal = change.ordinal;
                let at = patch_blob_file_off
                    .checked_add(snapshot.offset)?
                    .checked_add((ordinal as usize).checked_mul(24)?)?
                    .checked_add(8)?;
                for (i, word) in change.words.into_iter().enumerate() {
                    if change.mask & (1 << i) != 0 {
                        additional_checks.push((at.checked_add(i * 4)?, word));
                    }
                }
                route_changes.push(bald_elf_incr_route::Change {
                    blob_offset: patch_blob_file_off,
                    section: target as u32,
                    ordinal,
                });
            }
            if let Err(at) = drifted.binary_search(&id) {
                drifted.insert(at, id);
            }
        }
        let hash_fields = pb.hash_field_offsets(section)?;
        secs.push(PatchSec::refresh_only(
            hash_fields
                .section
                .map(|offset| patch_blob_file_off + offset),
            fp.secs[i].sechash,
            hash_fields
                .relocation_window
                .map(|offset| patch_blob_file_off + offset),
            fp.secs[i].winhash,
        ));
    }
    if defer_symtab {
        let symtab_section = pb.symtab_idx?;
        let i = symtab_section.index();
        if !pb.incremental
            || fp.masked_symtab_hash != pb.masked_symtab_hash
            || fp.sym_sizes.len() != pb.sym_sizes.len()
        {
            return None;
        }
        let sec = &fp.secs[i];
        let (so, sn) = (sec.body.offset, sec.body.len);
        // Resolve extended indices only if a changed size needs one. The
        // marker is not section 65535, even when that section exists.
        let extended = std::cell::LazyCell::new(|| {
            let view = bald_elf64_view::Elf64View::parse(&data).ok()?;
            (0..nsec).find_map(|index| {
                let section = view.section(index)?;
                (section.section_type() == bald_elf_types::SHT_SYMTAB_SHNDX
                    && section.link() as usize == i)
                    .then(|| data.get(section.file_range(data.len())?))
                    .flatten()
            })
        });
        let mut writes = Vec::new();
        for k in 0..fp.sym_sizes.len() {
            let input_symbol = SymbolId::from_usize_unchecked(k);
            if fp.sym_sizes[k] == pb.sym_sizes[k] {
                continue;
            }
            if 24 * (k + 1) > sn {
                return None;
            }
            let e = &data[so + 24 * k..so + 24 * k + 24];
            let st_info = e[4];
            let raw = u16::from_le_bytes([e[6], e[7]]);
            let st_shndx = if raw == bald_elf_types::SHN_XINDEX {
                rd_u32((*extended)?, k.checked_mul(4)?)? as usize
            } else if raw >= bald_elf_types::SHN_LORESERVE {
                return None;
            } else {
                raw as usize
            };
            if st_shndx >= nsec || !patched[st_shndx] {
                return None;
            }
            let mut new_size = rd_u64(e, 16)?;
            let start = rd_u64(e, 8)?;
            if let Some(ranges) = pb.deletions.get(&SectionId::from_usize_unchecked(st_shndx))
                && let Some(end) = start.checked_add(new_size)
            {
                // Match Deletions::remap_size: the tables describe the relaxed
                // output, while st_size and deletion coordinates name the input.
                // Skip unrelated predecessors without scanning them per symbol.
                let first = ranges.partition_point(|&(offset, count)| {
                    u64::from(offset) + u64::from(count) <= start
                });
                let removed = ranges[first..]
                    .iter()
                    .take_while(|&&(offset, count)| u64::from(offset) + u64::from(count) <= end)
                    .map(|&(_, count)| u64::from(count))
                    .sum::<u64>();
                new_size = new_size.saturating_sub(removed);
            }
            if let Some(&slot) = pb.sym_slots.get(&input_symbol) {
                if pb.out_symtab_off == 0 {
                    return None;
                }
                writes.push(FieldWrite {
                    target: crate::FieldTarget::Section,
                    output_offset: pb.out_symtab_off + slot.index() as u64 * 24 + 16,
                    value: new_size,
                    width: 8,
                });
            }
            // If the symbol was not emitted into the output symtab (stripped
            // or unnamed), there is nothing to repair.
            // An EXPORTED global's size also lives in its dynsym entry.
            // The dynamic writer records a slot for every dynsym entry
            // defined by a regular object symbol, so absence from the map
            // proves the symbol isn't exported — symtab-only is complete.
            if st_info >> 4 != 0
                && pb.has_dynsym
                && let Some(&slot) = pb.dynsym_slots.get(&input_symbol)
            {
                if pb.out_dynsym_off == 0 {
                    return None;
                }
                writes.push(FieldWrite {
                    target: crate::FieldTarget::Section,
                    output_offset: pb.out_dynsym_off + slot.index() as u64 * 24 + 16,
                    value: new_size,
                    width: 8,
                });
            }
        }
        let symbol_sizes = secs_symsize_commits(patch_blob_file_off, &pb, &fp)?;
        symbol_sizes_changed = !symbol_sizes.is_empty();
        symsize_commits.extend(symbol_sizes);
        let hash_fields = pb.hash_field_offsets(symtab_section)?;
        secs.push(PatchSec {
            out_off: None,
            size: 0,
            src_off: 0,
            mode: PatchMode::FieldWrites { writes },
            sechash_field_off: hash_fields
                .section
                .map(|offset| patch_blob_file_off + offset),
            new_sechash: fp.secs[i].sechash,
            winhash_field_off: hash_fields
                .relocation_window
                .map(|offset| patch_blob_file_off + offset),
            new_winhash: fp.secs[i].winhash,
        });
    }
    if defer_eh {
        // Instruction deletion also rewrites constant FDE ranges. Such bodies
        // need the layout pass; restoring only pointer relocations is unsafe.
        if pb
            .jobs
            .keys()
            .any(|section| pb.flags[section.index()] & 64 != 0)
        {
            return None;
        }
        let eh_shndx = pb.eh_shndx?;
        let i = eh_shndx.index();
        let hash_fields = pb.hash_field_offsets(eh_shndx)?;
        let eh = fp.eh.as_ref()?;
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
            || eh.shndx != eh_shndx
            || eh.struct_hash != pb.eh_struct_hash
            || eh.fdes.len() != pb.fdes.len()
        {
            return None;
        }
        let sec = &fp.secs[i];
        // Relocation identity: the .rela.eh_frame section must be
        // byte-identical to the recorded generation (its own sechash is
        // judged here, not in the main loop — RELA sections are deferred).
        if let Some(j) =
            (0..nsec).find(|&j| fp.rela_target[j].is_some_and(|target| target.index() == i))
            && fp.secs[j].sechash != pb.sechash[j]
        {
            return None;
        }
        // Per-FDE restore windows from the CURRENT relas (verified equal to
        // the old): field offsets are record-relative.
        let mut relas: Vec<(u64, u64)> = Vec::new(); // (r_offset, width)
        if let Some(rela) = &sec.rela {
            for r in rela.bytes(&data)?.as_chunks::<24>().0 {
                let rtype = rd_u32(r, 8)?;
                let width = match (fp.arch, rtype) {
                    (Arch::X86_64, R_X86_64_64 | R_X86_64_PC64) => 8,
                    (Arch::X86_64, R_X86_64_PC32 | R_X86_64_PLT32 | R_X86_64_32 | R_X86_64_32S) => {
                        4
                    }
                    (Arch::Aarch64, R_AARCH64_ABS64 | R_AARCH64_PREL64) => 8,
                    (Arch::Aarch64, R_AARCH64_ABS32 | R_AARCH64_PREL32) => 4,
                    (Arch::Riscv64, R_RISCV_64) => 8,
                    (Arch::Riscv64, R_RISCV_32 | R_RISCV_32_PCREL) => 4,
                    _ => return None,
                };
                relas.push((rd_u64(r, 0)?, width));
            }
        }
        for (nf, of) in eh.fdes.iter().zip(&pb.fdes) {
            if nf.in_off != of.in_off || nf.len != of.len {
                return None;
            }
            let Some(out_off) = of.out_off else {
                continue; // not emitted (function gc'd): nothing to repair
            };
            let (in_off, len) = (nf.in_off as usize, nf.len as usize);
            let mut windows = vec![PatchWindow { start: 4, end: 8 }]; // CIE pointer
            for &(r_off, width) in &relas {
                let Some(rel) = (r_off as usize).checked_sub(in_off) else {
                    continue;
                };
                if rel >= len {
                    continue;
                }
                if rel + width as usize > len {
                    return None;
                }
                windows.push(PatchWindow {
                    start: rel,
                    end: rel + width as usize,
                });
            }
            secs.push(PatchSec {
                out_off: Some(out_off),
                size: len as u64,
                src_off: sec.body.offset + in_off,
                mode: PatchMode::Window {
                    windows,
                    zero_to: 0,
                },
                sechash_field_off: hash_fields
                    .section
                    .map(|offset| patch_blob_file_off + offset),
                new_sechash: sec.sechash,
                winhash_field_off: hash_fields
                    .relocation_window
                    .map(|offset| patch_blob_file_off + offset),
                new_winhash: sec.winhash,
            });
        }
        // All FDEs skipped (nothing emitted): still refresh the hashes.
        secs.push(PatchSec::refresh_only(
            hash_fields
                .section
                .map(|offset| patch_blob_file_off + offset),
            sec.sechash,
            hash_fields
                .relocation_window
                .map(|offset| patch_blob_file_off + offset),
            sec.winhash,
        ));
    }
    Some(PatchFile {
        protected_tails,
        route_changes,
        member_drifts: None,
        branches_changed: fp.branch_hash != pb.branch_hash,
        symbol_sizes_changed,
        // The caller, which holds the blob, computes it (see
        // `bald_fast_relink_cache`'s `build_patch_file`).
        new_patch_check: 0,
        additional_checks,
        path: c.path.to_owned(),
        input_size: data.len() as u64,
        data,
        secs,
        drifted,
        symsize_commits,
        note_size_off: c.size_field_off,
        note_mtime_off: c.mtime_field_off,
        note_chash_off: c.chash_field_off,
        entry_mtime_off: cached.entry_mtime_off,
        new_chash,
        verified_time,
    })
}
