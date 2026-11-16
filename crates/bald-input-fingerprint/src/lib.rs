pub mod archive;
mod branches;

use bald_elf_types::{
    Arch, ET_REL, GRP_COMDAT, R_X86_64_SIZE32, R_X86_64_SIZE64, SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_GROUP,
    SHF_MERGE, SHT_CREL, SHT_GROUP, SHT_NOBITS, SHT_NOTE, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
    SHT_SYMTAB_SHNDX,
};
use bald_input_patch_spans::relocations::{relocation_windows_tracking, windows_of};
use bald_input_patch_spans::union::WindowUnion;
use bald_input_window_proof::{ProofInput, WindowProofs};

use bald_binary_read::read_u64_le as rd_u64;
use bald_eh_frame_read::{Entry, Format};
use bald_elf_abi::Rela;
use bald_elf64_view::{Elf64View, SectionHeader};
use bald_input_types::SectionId;

const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;

/// A recorded content hash meaning the bytes were not hashed: `probe_hash`
/// never returns it, so it matches no file.
pub const UNKNOWN_CONTENT_HASH: u64 = 0;

/// From this many bytes an input is hashed in pieces, on several cores.
pub const WIDE: usize = 64 << 20;
const PIECE: usize = 8 << 20;

/// Unchanged-byte proof: XXH3-128 folded to 64 bits. Timestamp churn relies
/// on this hash alone; the previous multiply-xor lanes cancelled paired
/// high-bit edits.
///
/// An input of [`WIDE`] bytes or more is the hash of its length and of
/// each 8 MiB piece's XXH3-128, the pieces hashed on threads of their own:
/// one core took 115 ms for a gigabyte archive, on every relink that read
/// it. The threads are not the link's pool's, whose workers take other
/// work while they wait and may then ask for what the caller is making.
pub fn probe_hash(bytes: &[u8]) -> u64 {
    // An archive's is its members' (`archive`).
    let members = bytes.len() >= archive::LEAST && bytes.starts_with(b"!<arch>\n");
    if let Some(hash) = members.then(|| archive::hash(bytes)).flatten() {
        return fold_hash(hash);
    }
    if bytes.len() < WIDE {
        return fold_hash(twox_hash::XxHash3_128::oneshot(bytes));
    }
    let pieces: Vec<&[u8]> = bytes.chunks(PIECE).collect();
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(pieces.len()).min(16);
    let mut hashes = vec![0u128; pieces.len()];
    std::thread::scope(|scope| {
        let share = pieces.len().div_ceil(threads);
        for (pieces, hashes) in pieces.chunks(share).zip(hashes.chunks_mut(share)) {
            scope.spawn(move || {
                for (piece, hash) in pieces.iter().zip(hashes) {
                    *hash = twox_hash::XxHash3_128::oneshot(piece);
                }
            });
        }
    });
    let mut whole = twox_hash::XxHash3_128::new();
    whole.write(&(bytes.len() as u64).to_le_bytes());
    hashes.iter().for_each(|hash| whole.write(&hash.to_le_bytes()));
    fold_hash(whole.finish_128())
}

/// [`probe_hash`] of bytes that arrive in pieces, fewer than [`WIDE`] in all.
pub struct ProbeHasher(twox_hash::XxHash3_128);

impl Default for ProbeHasher {
    fn default() -> Self {
        Self(twox_hash::XxHash3_128::new())
    }
}

impl ProbeHasher {
    pub fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
    }

    pub fn finish(self) -> u64 {
        fold_hash(self.0.finish_128())
    }
}

fn fold_hash(wide: u128) -> u64 {
    let folded = (wide as u64) ^ ((wide >> 64) as u64);
    if folded == UNKNOWN_CONTENT_HASH { 1 } else { folded }
}

#[test]
fn a_wide_input_is_told_from_one_that_differs_anywhere() {
    let mut bytes = vec![7u8; WIDE + 3 * PIECE + 5];
    let hash = probe_hash(&bytes);
    assert_eq!(hash, probe_hash(&bytes.clone()));
    for at in [0, PIECE - 1, PIECE, WIDE, bytes.len() - 1] {
        bytes[at] ^= 0x80;
        assert_ne!(probe_hash(&bytes), hash, "{at}");
        bytes[at] ^= 0x80;
    }
    // Nor is it one of the same pieces with another length.
    assert_ne!(probe_hash(&bytes[..bytes.len() - 1]), hash);
    assert_ne!(probe_hash(&bytes[..WIDE - 1]), probe_hash(&bytes[..WIDE]));
}

#[test]
fn pieces_hash_as_the_whole_does() {
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
    for size in [1, 7, 4096, 65_536, 300_000] {
        let mut pieces = ProbeHasher::default();
        bytes.chunks(size).for_each(|piece| pieces.write(piece));
        assert_eq!(pieces.finish(), probe_hash(&bytes));
    }
    assert_eq!(ProbeHasher::default().finish(), probe_hash(&[]));
}

#[test]
fn folded_digests_keep_both_lanes_and_reserve_zero() {
    assert_eq!(fold_hash(0), 1);
    assert_eq!(fold_hash(7), 7);
    assert_eq!(fold_hash(7 << 64), 7);
    assert_eq!(fold_hash((7 << 64) | 7), 1);
    assert_eq!(fold_hash((7 << 64) | 3), 4);
}

/// Sorted, disjoint old-output ranges retained instead of new input. Allocated
/// relocations use `win_range`, or on x86-64 and PPC64 the bytes they rewrite; RISC-V ALIGN covers its full NOP run,
/// including deletions. Nonallocated relocations retain only their written
/// field, so adjacent MD5/line bytes can change without a full link.
pub fn relocation_windows(arch: Arch, records: &[u8], section_len: usize, alloc: bool) -> Option<Vec<(usize, usize)>> {
    relocation_windows_tracking(arch, records, section_len, alloc, &mut false)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileSpan {
    pub offset: usize,
    pub len: usize,
}

const _: [(); std::mem::size_of::<(usize, usize)>()] = [(); std::mem::size_of::<FileSpan>()];

/// Per-section eligibility for content drift. Ineligible kinds either feed
/// link decisions bytewise (symtab, strtab, relas, groups, notes, merge
/// fragments, eh_frame) or are transformed on copy (compressed).
fn drift_eligible(sh_type: u32, sh_flags: u64, name: &[u8], machine: u16) -> bool {
    !(matches!(
        sh_type,
        SHT_SYMTAB | SHT_SYMTAB_SHNDX | SHT_STRTAB | SHT_RELA | SHT_REL | SHT_CREL
            | SHT_GROUP | SHT_NOTE
    )
        || sh_type >= 0x6000_0000 // OS/processor metadata: profiles, address significance, attributes
        || sh_flags & (SHF_MERGE | SHF_COMPRESSED) != 0
        // The layout merges both the unsuffixed name and .eh_frame.*.
        // Suffixed records have no linear copy job, so they must remain
        // opaque rather than refreshing their hash without rewriting them.
        || name == b".eh_frame" || name.starts_with(b".eh_frame.")
        // These bytes are diagnostics, not an output contribution. Replaying
        // yesterday's warnings after a payload edit loses the current message.
        || name == b".gnu.warning" || name.starts_with(b".gnu.warning.")
        // Converted legacy arrays reverse their pointer entries. The patch
        // copier assumes linear input/output offsets, so edits need a full link.
        || matches!(name, b".ctors" | b".dtors")
        || name.starts_with(b".ctors.") || name.starts_with(b".dtors.")
        // Merged into one table (`bald-sframe`) rather than placed: an edit
        // changes its FDEs or FREs, which only a full link rewrites.
        || name == b".sframe"
        // These inputs are consumed by name, even with an ordinary section type.
        || matches!(name, b".note.gnu.property" | b".riscv.attributes")
        || name == b".ARM.attributes" && machine == bald_elf_types::EM_AARCH64)
}

pub struct SecFp {
    pub sechash: u64,
    pub winhash: u64,
    pub eligible: bool,
    /// True iff the layout pads this section to its incremental slot.
    pub pad: bool,
    /// SHF_EXECINSTR: code repairs may change bytes before patch copies run.
    pub executable: bool,
    /// File range of the section's bytes (zero-length for NOBITS/empty).
    pub body: FileSpan,
    /// The section's relocation records, if it has any.
    pub rela: Option<RelaRecords>,
    /// SHF_ALLOC: whether relocations may relax the bytes around them.
    pub alloc: bool,
    /// Whether a relocation table targets the section. Only these can have
    /// a non-zero `winhash`, and the section headers fix the set.
    pub relocated: bool,
    /// How a patch detects that the section changed.
    pub check: SectionCheck,
}

/// How a patch detects a change to a section. Outside `--incremental` the
/// cache records most sections without a hash of their own; everything else
/// is `Hashed`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SectionCheck {
    /// By its own stored hash.
    Hashed,
    /// Placed and eligible, so its bytes in the output are its input's
    /// outside relocation windows: compared with the output.
    Output,
    /// An unplaced, non-debug COMDAT member. It never reaches the output,
    /// and which copy is kept depends on order and group signatures, which
    /// are checked elsewhere.
    Ignored,
    /// Ineligible (relocation tables, groups, merged strings...): any change
    /// is fatal without `--incremental`, so one hash per object covers them.
    Aggregate,
}

/// A section's relocations as `Elf64_Rela` records: an SHT_RELA table in
/// place, or an SHT_CREL table decoded into the same form.
pub enum RelaRecords {
    File(FileSpan),
    Decoded(Vec<u8>),
}

impl RelaRecords {
    pub fn bytes<'a>(&'a self, data: &'a [u8]) -> Option<&'a [u8]> {
        match self {
            Self::File(span) => data.get(span.offset..span.offset.checked_add(span.len)?),
            Self::Decoded(bytes) => Some(bytes),
        }
    }

    /// RELA-format bytes of decoded CREL records.
    fn from_crel(relas: &[Rela]) -> Self {
        let mut bytes = Vec::with_capacity(relas.len() * 24);
        for rela in relas {
            bytes.extend_from_slice(&rela.r_offset.to_le_bytes());
            bytes.extend_from_slice(&rela.r_info.to_le_bytes());
            bytes.extend_from_slice(&rela.r_addend.to_le_bytes());
        }
        Self::Decoded(bytes)
    }
}

/// Decode a CREL table. Without explicit addends it has REL semantics, which
/// the patch path does not handle.
fn decode_crel(table: &[u8]) -> Option<Vec<Rela>> {
    if !bald_elf_crel::has_addends(table).ok()? {
        return None;
    }
    bald_elf_crel::decode(table).ok()
}

/// One FDE record's boundaries in an input .eh_frame section.
#[derive(Clone, Copy, PartialEq)]
pub struct FdeRec {
    /// Section-relative offset of the record (its length field).
    pub in_off: u32,
    /// Total record length INCLUDING the 4-byte length field.
    pub len: u32,
}

pub struct EhFp {
    pub shndx: SectionId,
    /// Hash over the record STRUCTURE — kind, offset, and length of every
    /// record, each FDE's CIE pointer, raw initial PC and empty-range status,
    /// and each CIE's full bytes. Other FDE bodies
    /// may drift freely
    /// (pc_range, CFI advance deltas, padding): the patch copies them
    /// wholesale and restores the linker-written fields. Anything
    /// structural must be byte-stable or the section is opaque.
    pub struct_hash: u64,
    pub fdes: Vec<FdeRec>,
}

#[repr(C)]
pub struct EhRecords {
    struct_hash: u64,
    fdes: Vec<FdeRec>,
}

const _: [(); std::mem::size_of::<(u64, Vec<FdeRec>)>()] = [(); std::mem::size_of::<EhRecords>()];

/// Minimal .eh_frame walk: record boundaries and kinds only. The output's
/// FDE bytes are the input's verbatim except the CIE-pointer field and
/// relocated fields, so the patcher never needs to interpret DWARF —
/// anything surprising returns None and the section is treated as opaque
/// (drift -> full link).
pub fn eh_records(sec: &[u8]) -> Option<EhRecords> {
    let mut h = FNV_OFFSET;
    let mut fdes = Vec::new();
    let mut encoding = None;
    for entry in bald_eh_frame_read::records(sec) {
        let record = match entry.ok()? {
            Entry::Terminator { .. } => break,
            Entry::Record(record) => record,
        };
        if record.format() != Format::Dwarf32 {
            return None;
        }
        let pos = record.offset();
        let end = record.end();
        let in_off = u32::try_from(pos).ok()?;
        let record_len = u32::try_from(record.total_len()).ok()?;
        let is_cie = record.is_cie();
        h ^= (pos as u64) ^ ((end as u64) << 32);
        if is_cie {
            h = mix_bytes(h, &record.bytes()[4..8]);
            h = mix_bytes(h, record.bytes());
        } else {
            // The search table observes the initial PC and whether the range
            // is empty. Nonzero range changes and CFI edits remain patchable.
            let cie = record.id_offset().checked_sub(record.id() as usize)?;
            let enc = match encoding {
                Some((previous, enc)) if previous == cie => enc,
                _ => {
                    let enc = bald_eh_frame_read::augmentation::parse_cie_fde_enc(sec.get(cie..)?, 8).ok()?;
                    encoding = Some((cie, enc));
                    enc
                }
            };
            let width = match enc & 0x0f {
                0 | 4 | 12 => 8,
                3 | 11 => 4,
                _ => return None,
            };
            let empty = record.body().get(width..width * 2)?.iter().all(|&b| b == 0);
            let mut proof = [0u8; 13];
            proof[..4].copy_from_slice(&record.bytes()[4..8]);
            proof[4..4 + width].copy_from_slice(record.body().get(..width)?);
            proof[4 + width] = u8::from(empty);
            h = mix_bytes(h, &proof[..5 + width]);
            fdes.push(FdeRec { in_off, len: record_len });
        }
    }
    Some(EhRecords { struct_hash: h, fdes })
}

pub struct Fingerprint {
    pub arch: Arch,
    /// A symbol-size edit requires reapplying relocations across the link.
    pub size_relocations: bool,
    /// Jump edges and the discovery gate read by branch-to-branch optimization.
    pub branch_hash: u64,
    pub shdr_hash: u64,
    pub strtab_hash: u64,
    /// Symtab hash excluding compact st_size values, compared per symbol.
    /// Sizes exceeding u32 remain hashed because the compact table cannot
    /// distinguish their full values.
    pub masked_symtab_hash: u64,
    /// Section index of the symtab, when the input has one.
    pub symtab_idx: Option<SectionId>,
    /// Every symbol's st_size, saturated to u32.
    pub sym_sizes: Vec<u32>,
    /// The (single) .eh_frame section's patchable view, when parseable.
    pub eh: Option<EhFp>,
    pub secs: Vec<SecFp>,
    /// Invocation-owned windows retained only for a patch, never cache preparation.
    pub patch_windows: Option<Vec<WindowUnion>>,
    /// Bounded, immutable proofs appended only when recording a cache.
    pub window_proofs: Vec<u8>,
    /// For each section that IS an SHT_RELA or SHT_CREL table: the section it
    /// relocates, or `None` for non-relocation sections. A rela section's drift is judged by
    /// its TARGET's verdict — a resize validates the rela pairwise.
    pub rela_target: Vec<Option<SectionId>>,
    /// `aggregate_hash` over the `SectionCheck::Aggregate` sections.
    pub aggregate_hash: u64,
    /// [`tls_shape`] of its thread-local sections.
    pub tls_shape: u64,
    /// [`notes`] of its loaded note sections.
    pub notes: u64,
}

/// A hash of an object's loaded note sections' bytes, in their order: its
/// GNU properties, which a link merges with every other object's into the
/// image's, among them.
pub fn notes<'a>(sections: impl Iterator<Item = &'a [u8]>) -> u64 {
    sections.fold(FNV_OFFSET, |hash, bytes| mix_bytes(hash ^ bytes.len() as u64, bytes))
}

/// A hash of an object's thread-local sections, each by its type, size and
/// alignment, in their order: what an object adds to the block every thread
/// gets, whose size and alignment the loader reads from the image.
pub fn tls_shape(sections: impl Iterator<Item = (u32, u64, u64)>) -> u64 {
    sections.fold(FNV_OFFSET, |hash, (kind, size, align)| {
        let hash = mix_bytes(hash, &kind.to_le_bytes());
        mix_bytes(mix_bytes(hash, &size.to_le_bytes()), &align.to_le_bytes())
    })
}

/// One hash over the sections `member` selects: their indices, sizes and
/// section hashes.
pub fn aggregate_hash(secs: &[SecFp], member: impl Fn(usize) -> bool) -> u64 {
    let mut h = FNV_OFFSET;
    for (i, sec) in secs.iter().enumerate().filter(|&(i, _)| member(i)) {
        let fields = [i as u64, sec.body.len as u64, sec.sechash];
        h = mix_bytes(h, bytemuck::cast_slice(&fields));
    }
    h
}

/// XXH3 keeps the ordered structural and relocation-window proofs
/// sensitive to paired high-bit edits. Multiply/xor word mixing let those
/// edits cancel exactly, even though the whole-file content hash differed.
#[inline]
fn mix_bytes(h: u64, bytes: &[u8]) -> u64 {
    (h.rotate_left(27) ^ twox_hash::XxHash3_64::oneshot(bytes)).wrapping_mul(0x0000_0100_0000_01B3)
}

struct SectionView {
    sh_type: u32,
    flags: u64,
    body: FileSpan,
}

#[inline(always)]
fn section_name_or_empty<'a>(view: Elf64View<'a>, section: SectionHeader<'a>) -> &'a [u8] {
    view.section_name(section).unwrap_or(b"")
}

/// Checked zero-copy section walk. Malformed or unpatchable inputs decline;
/// the cached architecture is compared before any patch judgment.
pub fn fingerprint(data: &[u8]) -> Option<Fingerprint> {
    fingerprint_keeping(data, true, None, &[], None, None, false)
}

/// A fingerprint for the cache, which needs decoded CREL records only for
/// `--incremental` relocation snapshots. Holding them for every object of a
/// big link cost gigabytes of memory. Outside `--incremental`, sections are
/// classified by `SectionCheck` using which ones are `placed` in the output.
/// Sorted `opaque` contributions feed derived payloads and must stay immutable.
pub fn fingerprint_for_cache(
    data: &[u8],
    incremental: bool,
    placed: &dyn Fn(usize) -> bool,
    opaque: &[SectionId],
) -> Option<Fingerprint> {
    let placed = (!incremental).then_some(placed);
    fingerprint_keeping(data, incremental, placed, opaque, None, None, true)
}

/// Skip selected body hashes; callers must compare these bytes with a proved
/// output. Structural and relocation-window proofs remain complete.
pub fn fingerprint_for_patch(data: &[u8], output_compared: &dyn Fn(usize) -> bool) -> Option<Fingerprint> {
    fingerprint_keeping(data, true, None, &[], Some(output_compared), None, false)
}

/// Reuse checked cache proofs for unchanged tables and protected bytes.
pub fn fingerprint_for_patch_reusing(
    data: &[u8],
    output_compared: &dyn Fn(usize) -> bool,
    proofs: &WindowProofs<'_>,
) -> Option<Fingerprint> {
    fingerprint_keeping(data, true, None, &[], Some(output_compared), Some(proofs), false)
}

/// Cross-object size dependencies survive even when an object's patch
/// fingerprint is unavailable (for example, compressed relocation targets).
/// Only the rare failed-fingerprint path needs this independent table walk.
pub fn size_dependencies(data: &[u8]) -> Option<bool> {
    let view = Elf64View::parse(data).ok()?;
    if view.machine() != bald_elf_types::EM_X86_64 {
        return Some(false);
    }
    let sized = |kind| matches!(kind, R_X86_64_SIZE32 | R_X86_64_SIZE64);
    for i in 0..view.section_count() {
        let section = view.section(i)?;
        let found = match section.section_type() {
            SHT_RELA => data
                .get(section.file_range(data.len())?)?
                .as_chunks::<24>()
                .0
                .iter()
                .any(|r| rd_u64(r, 8).is_some_and(|info| sized(info as u32))),
            SHT_CREL => {
                bald_elf_crel::decode(data.get(section.file_range(data.len())?)?).ok()?.iter().any(|r| sized(r.rtype()))
            }
            _ => continue,
        };
        if found {
            return Some(true);
        }
    }
    Some(false)
}

fn fingerprint_keeping(
    data: &[u8],
    keep_decoded: bool,
    placed: Option<&dyn Fn(usize) -> bool>,
    opaque: &[SectionId],
    output_compared: Option<&dyn Fn(usize) -> bool>,
    cached_windows: Option<&WindowProofs<'_>>,
    record_proofs: bool,
) -> Option<Fingerprint> {
    let view = Elf64View::parse(data).ok()?;
    let arch = Arch::from_machine(view.machine())?;
    // Transcoded tables retain their target payload bytes. New width/order
    // paths are checked for same-size edits by the patch planner. PPC64 code
    // protects relocated instructions; descriptor sections remain opaque.
    if view.object_type() != ET_REL
        || !matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64 | Arch::X86 | Arch::Ppc64)
    {
        return None;
    }
    let shnum = view.section_count();
    let bytes_of = |span: FileSpan| &data[span.offset..span.offset + span.len];
    let sec_range = |i: usize| -> Option<SectionView> {
        let sh = view.section(i)?;
        let sh_type = sh.section_type();
        let body = if sh_type == SHT_NOBITS {
            FileSpan { offset: 0, len: 0 }
        } else {
            let range = sh.file_range(data.len())?;
            FileSpan { offset: range.start, len: range.len() }
        };
        Some(SectionView { sh_type, flags: sh.flags(), body })
    };
    // The symtab: its strtab's hash, a masked (st_size-zeroed) entry hash,
    // and the per-symbol sizes for the drift check.
    let mut strtab_hash = 0u64;
    let mut masked_symtab_hash = 0u64;
    let mut symtab_idx = None;
    let mut sym_sizes: Vec<u32> = Vec::new();
    let mut branch_target = false;
    for i in 0..shnum {
        let sh = view.section(i)?;
        if sh.section_type() == SHT_SYMTAB && symtab_idx.is_none() {
            symtab_idx = Some(SectionId::from_usize_unchecked(i));
            let link = sh.link() as usize;
            if link < shnum {
                strtab_hash = probe_hash(bytes_of(sec_range(link)?.body));
            }
            let extended = std::cell::LazyCell::new(|| {
                (0..shnum).find_map(|index| {
                    let section = view.section(index)?;
                    (section.section_type() == bald_elf_types::SHT_SYMTAB_SHNDX && section.link() as usize == i)
                        .then(|| Some(bytes_of(sec_range(index)?.body)))
                        .flatten()
                })
            });
            let mut h = FNV_OFFSET;
            for (index, e) in bytes_of(sec_range(i)?.body).as_chunks::<24>().0.iter().enumerate() {
                h = mix_bytes(h, &e[0..16]); // name, info, other, shndx, value
                let size = rd_u64(e, 16)?;
                if !branch_target && size <= 8 && matches!(arch, Arch::X86_64 | Arch::Aarch64) {
                    let section = u16::from_le_bytes([e[6], e[7]]);
                    let section = if section == bald_elf_types::SHN_XINDEX {
                        bald_binary_read::read_u32_le((*extended)?, index.checked_mul(4)?)? as usize
                    } else if section >= bald_elf_types::SHN_LORESERVE {
                        usize::MAX
                    } else {
                        section as usize
                    };
                    branch_target = branches::target(view, data, arch, section, e[4] & 15, rd_u64(e, 8)?)?;
                }
                // Sizes beyond the compact table stay immutable: saturation
                // must not hide edits to their full 64-bit values.
                if size > u64::from(u32::MAX) {
                    h = mix_bytes(h, &e[16..24]);
                }
                sym_sizes.push(size.min(u32::MAX as u64) as u32);
            }
            masked_symtab_hash = h;
            break;
        }
    }
    // Rela targets: rela_for[i] = index of the SHT_RELA/SHT_CREL section whose
    // sh_info names section i, and the reverse map.
    let mut rela_for: Vec<Option<SectionId>> = vec![None; shnum];
    let mut rela_target: Vec<Option<SectionId>> = vec![None; shnum];
    for (i, target) in rela_target.iter_mut().enumerate() {
        let sh = view.section(i)?;
        if matches!(sh.section_type(), SHT_RELA | SHT_CREL) {
            let info = sh.info() as usize;
            if info < shnum {
                rela_for[info] = Some(SectionId::from_usize_unchecked(i));
                *target = Some(SectionId::from_usize_unchecked(info));
            }
        }
    }
    // Members of COMDAT groups, for `SectionCheck::Ignored`.
    let mut comdat = vec![false; shnum];
    if placed.is_some() {
        for i in 0..shnum {
            let section = sec_range(i)?;
            let words = bytes_of(section.body).as_chunks::<4>().0;
            let is_comdat = words.first().map(|word| u32::from_le_bytes(*word)) == Some(GRP_COMDAT);
            if section.sh_type == SHT_GROUP && is_comdat {
                for word in &words[1..] {
                    if let Some(member) = comdat.get_mut(u32::from_le_bytes(*word) as usize) {
                        *member = true;
                    }
                }
            }
        }
    }
    let mut window_proof_bytes = Vec::new();
    let mut size_relocations = false;
    let mut branch_hash = FNV_OFFSET;
    let mut eh = None;
    let mut eh_count = 0;
    let mut secs = Vec::with_capacity(shnum);
    let mut patch_windows = output_compared.map(|_| Vec::with_capacity(shnum));
    // A successful probe has just hashed this table in this immutable input.
    // Retain one digest for its later section visit, never across invocations.
    let mut verified_table: Option<(SectionId, u64)> = None;
    for (i, &rela_idx) in rela_for.iter().enumerate() {
        let sh = view.section(i)?;
        let section = sec_range(i)?;
        let bytes = bytes_of(section.body);
        let name = section_name_or_empty(view, sh);
        // Reuse this name/body view instead of walking every section again
        // after fingerprinting, including on large ordinary patch links.
        if name == b".eh_frame" {
            eh_count += 1;
            if section.sh_type == SHT_PROGBITS
                && !bytes.is_empty()
                && let Some(records) = eh_records(bytes)
            {
                eh = Some(EhFp {
                    shndx: SectionId::from_usize_unchecked(i),
                    struct_hash: records.struct_hash,
                    fdes: records.fdes,
                });
            }
        }
        let eligible = drift_eligible(section.sh_type, section.flags, name, view.machine())
            && opaque.binary_search(&SectionId::from_usize_unchecked(i)).is_err()
            && !(arch == Arch::Ppc64 && name == b".opd");
        let debug = name.starts_with(b".debug_") || name.starts_with(b".zdebug_");
        let mut check = match placed {
            None => SectionCheck::Hashed,
            Some(placed) if eligible && placed(i) => SectionCheck::Output,
            Some(_) if eligible && comdat[i] && !debug => SectionCheck::Ignored,
            Some(_) if !eligible && symtab_idx.is_none_or(|symtab| symtab.index() != i) && name != b".eh_frame" => {
                SectionCheck::Aggregate
            }
            Some(_) => SectionCheck::Hashed,
        };
        if output_compared.is_some_and(|compare| compare(i)) {
            check = SectionCheck::Output;
        }
        let compared = matches!(check, SectionCheck::Output | SectionCheck::Ignored);
        let sechash = if section.body.len == 0 || compared {
            0
        } else if let Some((_, hash)) = verified_table.filter(|(index, _)| index.index() == i) {
            hash
        } else {
            probe_hash(bytes)
        };
        let mut rela = None;
        let (winhash, windows, regular) = if let Some(rela_idx) = rela_idx.filter(|_| section.body.len > 0) {
            let table = sec_range(rela_idx.index())?;
            let alloc = section.flags & SHF_ALLOC != 0;
            let len = section.body.len;
            let reused = if eligible && table.sh_type == SHT_RELA {
                cached_windows.and_then(|proofs| proofs.probe(i, arch, section.flags, bytes, bytes_of(table.body)))
            } else {
                None
            };
            if let Some(reused) = reused {
                verified_table = Some((rela_idx, fold_hash(reused.table_hash)));
                // Proofs cover non-executable data; the branch walk has no edges.
                rela = Some(RelaRecords::File(table.body));
                size_relocations |= reused.size_relocations;
                (reused.winhash, Vec::new(), Some(reused.windows))
            } else {
                let windows = if table.sh_type == SHT_CREL {
                    // The cache keeps decoded records only when it snapshots them.
                    let relas = decode_crel(bytes_of(table.body))?;
                    let pairs = relas.iter().map(|r| Some((r.r_offset, r.r_info as u32, r.r_addend as u64)));
                    let windows = windows_of(arch, pairs, len, alloc, &mut size_relocations)?;
                    branch_hash = branches::extend(branch_hash, arch, i, section.flags, bytes, relas.iter().copied());
                    rela = keep_decoded.then(|| RelaRecords::from_crel(&relas));
                    windows
                } else {
                    branch_hash = branches::extend(
                        branch_hash,
                        arch,
                        i,
                        section.flags,
                        bytes,
                        bytes_of(table.body).as_chunks::<24>().0.iter().map(|r| Rela {
                            r_offset: rd_u64(r, 0).unwrap(),
                            r_info: rd_u64(r, 8).unwrap(),
                            r_addend: rd_u64(r, 16).unwrap() as i64,
                        }),
                    );
                    rela = Some(RelaRecords::File(table.body));
                    relocation_windows_tracking(arch, bytes_of(table.body), len, alloc, &mut size_relocations)?
                };
                let mut h = FNV_OFFSET;
                for &(lo, hi) in &windows {
                    h = mix_bytes(h ^ (lo as u64), &bytes[lo..hi]);
                }
                if record_proofs && eligible && table.sh_type == SHT_RELA {
                    bald_input_window_proof::record(
                        &mut window_proof_bytes,
                        ProofInput {
                            section: i,
                            arch,
                            flags: section.flags,
                            body: bytes,
                            records: bytes_of(table.body),
                            windows: &windows,
                            winhash: h,
                        },
                    );
                }
                (h, windows, None)
            }
        } else {
            (0, Vec::new(), None)
        };
        if let Some(retained) = &mut patch_windows {
            retained.push(match regular {
                Some(windows) => WindowUnion::Regular(windows),
                None => WindowUnion::from_pairs(windows),
            });
        }
        secs.push(SecFp {
            sechash,
            winhash,
            eligible,
            check,
            // Mirrors the layout's incremental_pad_eligible exactly: the out
            // name starts with ".text" iff the input name does (output_name
            // either collapses ".text.*" to ".text" or keeps the input name
            // verbatim), so this input-side predicate identifies precisely
            // the sections the layout padded to a slot. Size drift is only
            // sound where that slack actually exists.
            pad: section.sh_type == SHT_PROGBITS
                && section.flags & SHF_EXECINSTR != 0
                && section_name_or_empty(view, sh).starts_with(b".text"),
            body: section.body,
            rela,
            executable: section.flags & SHF_EXECINSTR != 0,
            alloc: section.flags & SHF_ALLOC != 0,
            relocated: rela_idx.is_some(),
        });
    }
    // Masked section-header hash: EXCLUDES each entry's sh_offset and
    // sh_size (bytes 24..40) so a size-drifting section — which shifts its
    // own size and every later section's file offset — doesn't change the
    // hash. Sizes are compared explicitly per section instead; everything
    // else (names, types, flags, links, alignments, entsizes, the section
    // COUNT) must still match exactly. NOBITS sizes have no file body to
    // compare, so keep their full memory sizes in this structural hash.
    let mut sh = mix_bytes(FNV_OFFSET, &data[..24]);
    // Keep e_shstrndx too: selecting another string table changes section
    // names even when every section header and body stays byte-identical.
    sh = mix_bytes(sh, &data[48..64]);
    for e in view.section_table_bytes().as_chunks::<64>().0 {
        sh = mix_bytes(sh, &e[0..24]);
        sh = mix_bytes(sh, &e[40..64]);
        // A discarded group's non-allocated PROGBITS member resolves its
        // references through the kept copy only while the two sizes match
        // (`bald-comdat-twins`), so its size is structure even unplaced.
        let flags = rd_u64(e, 8)? & (SHF_ALLOC | SHF_GROUP);
        let twin_key = e[4..8] == SHT_PROGBITS.to_le_bytes() && flags == SHF_GROUP;
        if twin_key || e[4..8] == SHT_NOBITS.to_le_bytes() {
            sh = mix_bytes(sh, &e[32..40]);
        }
    }
    if eh_count > 1 {
        eh = None; // multiple .eh_frame sections: treat as opaque
    }
    let aggregate_hash = aggregate_hash(&secs, |i| secs[i].check == SectionCheck::Aggregate);
    let thread_local = (view.section_table_bytes().as_chunks::<64>().0.iter())
        .filter(|e| rd_u64(&e[..], 8).is_some_and(|flags| flags & bald_elf_types::SHF_TLS != 0))
        .filter_map(|e| Some((u32::from_le_bytes([e[4], e[5], e[6], e[7]]), rd_u64(&e[..], 32)?, rd_u64(&e[..], 48)?)));
    let tls_shape = tls_shape(thread_local);
    let loaded_notes = (view.section_table_bytes().as_chunks::<64>().0.iter())
        .filter(|e| e[4..8] == 7u32.to_le_bytes() && e[8] & 2 != 0)
        .filter_map(|e| {
            data.get(usize::try_from(rd_u64(&e[..], 24)?).ok()?..)?.get(..usize::try_from(rd_u64(&e[..], 32)?).ok()?)
        });
    let notes = notes(loaded_notes);
    Some(Fingerprint {
        tls_shape,
        notes,
        size_relocations,
        branch_hash: mix_bytes(branch_hash, &[u8::from(branch_target)]),
        aggregate_hash,
        arch,
        shdr_hash: sh,
        strtab_hash,
        masked_symtab_hash,
        symtab_idx,
        sym_sizes,
        eh,
        secs,
        patch_windows,
        window_proofs: bald_input_window_proof::finish(window_proof_bytes),
        rela_target,
    })
}
