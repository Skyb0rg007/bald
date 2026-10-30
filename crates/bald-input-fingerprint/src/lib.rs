mod branches;

use bald_elf_types::{
    Arch, ET_REL, GRP_COMDAT, R_386_32, R_386_NONE, R_386_PC32, R_386_PLT32, R_AARCH64_ABS16,
    R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_NONE, R_AARCH64_PREL16, R_AARCH64_PREL32,
    R_AARCH64_PREL64, R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16,
    R_RISCV_ADD32, R_RISCV_ADD64, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_CALL, R_RISCV_CALL_PLT,
    R_RISCV_GOT_HI20, R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_LO12_S, R_RISCV_NONE,
    R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S, R_RISCV_RELAX,
    R_RISCV_RVC_BRANCH, R_RISCV_RVC_JUMP, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SET8,
    R_RISCV_SET16, R_RISCV_SET32, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16,
    R_RISCV_SUB32, R_RISCV_SUB64, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20,
    R_RISCV_TLSDESC_ADD_LO12, R_RISCV_TLSDESC_CALL, R_RISCV_TLSDESC_HI20,
    R_RISCV_TLSDESC_LOAD_LO12, R_RISCV_TPREL_ADD, R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I,
    R_RISCV_TPREL_LO12_S, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_DTPOFF32,
    R_X86_64_DTPOFF64, R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_SIZE32,
    R_X86_64_SIZE64, SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_GROUP, SHF_MERGE, SHT_CREL,
    SHT_GROUP, SHT_NOBITS, SHT_NOTE, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
    SHT_SYMTAB_SHNDX,
};

use bald_binary_read::read_u64_le as rd_u64;
use bald_eh_frame_read::{Entry, Format};
use bald_elf_abi::Rela;
use bald_elf64_view::{Elf64View, SectionHeader};
use bald_input_types::SectionId;

const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;

/// A recorded content hash meaning the bytes were not hashed: `probe_hash`
/// never returns it, so it matches no file.
pub const UNKNOWN_CONTENT_HASH: u64 = 0;

/// Unchanged-byte proof: XXH3-128 folded to 64 bits. Timestamp churn relies
/// on this hash alone; the previous multiply-xor lanes cancelled paired
/// high-bit edits.
pub fn probe_hash(bytes: &[u8]) -> u64 {
    let wide = twox_hash::XxHash3_128::oneshot(bytes);
    let folded = (wide as u64) ^ ((wide >> 64) as u64);
    if folded == UNKNOWN_CONTENT_HASH {
        1
    } else {
        folded
    }
}

/// Window a relocation may have rewritten: relaxations touch a few bytes
/// before the reloc (opcode/modrm rewrites reach back 4; TLS sequences 8
/// is safe) and up to 16 after (12-byte TLS rewrite + trailing imm32).
fn win_range(off: usize, len: usize) -> (usize, usize) {
    (
        off.saturating_sub(8).min(len),
        (off.saturating_add(16)).min(len),
    )
}

/// Bytes a non-allocated section's relocation writes, or `None` for a type
/// whose width this table does not know.
fn field_width(arch: Arch, rtype: u32) -> Option<usize> {
    Some(match (arch, rtype) {
        (Arch::X86, R_386_NONE)
        | (Arch::X86_64, R_X86_64_NONE)
        | (Arch::Aarch64, R_AARCH64_NONE)
        | (Arch::Riscv64, R_RISCV_NONE) => 0,
        // SET6/SUB6 rewrite the low six bits of a byte whose top two the
        // window then covers as input.
        (
            Arch::Riscv64,
            R_RISCV_ADD8 | R_RISCV_SUB8 | R_RISCV_SET8 | R_RISCV_SET6 | R_RISCV_SUB6,
        ) => 1,
        (Arch::Aarch64, R_AARCH64_ABS16 | R_AARCH64_PREL16)
        | (Arch::Riscv64, R_RISCV_ADD16 | R_RISCV_SUB16 | R_RISCV_SET16) => 2,
        (Arch::X86, R_386_32 | R_386_PC32 | R_386_PLT32)
        | (Arch::X86_64, R_X86_64_32 | R_X86_64_32S | R_X86_64_PC32 | R_X86_64_DTPOFF32)
        | (Arch::Aarch64, R_AARCH64_ABS32 | R_AARCH64_PREL32)
        | (
            Arch::Riscv64,
            R_RISCV_32 | R_RISCV_32_PCREL | R_RISCV_ADD32 | R_RISCV_SUB32 | R_RISCV_SET32,
        ) => 4,
        (Arch::X86_64, R_X86_64_64 | R_X86_64_PC64 | R_X86_64_DTPOFF64)
        | (Arch::Aarch64, R_AARCH64_ABS64 | R_AARCH64_PREL64)
        | (Arch::Riscv64, R_RISCV_64 | R_RISCV_ADD64 | R_RISCV_SUB64) => 8,
        _ => return None,
    })
}

/// Allocated RISC-V windows cover exactly the relocated instruction or
/// `auipc+jalr` pair. Relaxation rewrites/deletes only those bytes; ALIGN
/// covers the NOP run sized by its addend.
fn riscv_alloc_width(rtype: u32) -> Option<usize> {
    Some(match rtype {
        R_RISCV_RELAX => 0,
        R_RISCV_CALL | R_RISCV_CALL_PLT => 8,
        R_RISCV_RVC_BRANCH | R_RISCV_RVC_JUMP => 2,
        R_RISCV_BRANCH
        | R_RISCV_JAL
        | R_RISCV_HI20
        | R_RISCV_LO12_I
        | R_RISCV_LO12_S
        | R_RISCV_PCREL_HI20
        | R_RISCV_PCREL_LO12_I
        | R_RISCV_PCREL_LO12_S
        | R_RISCV_GOT_HI20
        | R_RISCV_TLS_GOT_HI20
        | R_RISCV_TLS_GD_HI20
        | R_RISCV_TPREL_HI20
        | R_RISCV_TPREL_ADD
        | R_RISCV_TPREL_LO12_I
        | R_RISCV_TPREL_LO12_S
        | R_RISCV_TLSDESC_HI20
        | R_RISCV_TLSDESC_LOAD_LO12
        | R_RISCV_TLSDESC_ADD_LO12
        | R_RISCV_TLSDESC_CALL => 4,
        // The longest ULEB128 a 64-bit value takes; its own continuation
        // bits, inside the window, say where it ends.
        R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => 10,
        _ => return field_width(Arch::Riscv64, rtype),
    })
}

/// Sorted, disjoint old-output ranges retained instead of new input. Allocated
/// relocations use `win_range`, or on x86-64 and PPC64 the bytes they rewrite; RISC-V ALIGN covers its full NOP run,
/// including deletions. Nonallocated relocations retain only their written
/// field, so adjacent MD5/line bytes can change without a full link.
pub fn relocation_windows(
    arch: Arch,
    records: &[u8],
    section_len: usize,
    alloc: bool,
) -> Option<Vec<(usize, usize)>> {
    relocation_windows_tracking(arch, records, section_len, alloc, &mut false)
}

fn relocation_windows_tracking(
    arch: Arch,
    records: &[u8],
    section_len: usize,
    alloc: bool,
    size_relocations: &mut bool,
) -> Option<Vec<(usize, usize)>> {
    let records = records.as_chunks::<24>().0;
    windows_of(
        arch,
        records.iter().map(|record| {
            Some((
                rd_u64(record, 0)?,
                rd_u64(record, 8)? as u32,
                rd_u64(record, 16)?,
            ))
        }),
        section_len,
        alloc,
        size_relocations,
    )
}

/// `relocation_windows` over (offset, type, addend) triples.
fn windows_of(
    arch: Arch,
    relocations: impl ExactSizeIterator<Item = Option<(u64, u32, u64)>>,
    section_len: usize,
    alloc: bool,
    size_relocations: &mut bool,
) -> Option<Vec<(usize, usize)>> {
    // Dispatch once per table so the common allocated x86-64 loop does not
    // repeatedly select an architecture or load unused explicit addends.
    if arch == Arch::X86_64 && alloc {
        windows_for::<true>(arch, relocations, section_len, alloc, size_relocations)
    } else {
        windows_for::<false>(arch, relocations, section_len, alloc, size_relocations)
    }
}

fn windows_for<const X86_ALLOC: bool>(
    arch: Arch,
    relocations: impl ExactSizeIterator<Item = Option<(u64, u32, u64)>>,
    section_len: usize,
    alloc: bool,
    size_relocations: &mut bool,
) -> Option<Vec<(usize, usize)>> {
    let arch = if X86_ALLOC { Arch::X86_64 } else { arch };
    let alloc = alloc || X86_ALLOC;
    let mut saw_sizes = false;
    let mut ordered = true;
    let max_windows = relocations.len();
    let mut windows: Vec<(usize, usize)> = Vec::with_capacity(max_windows.min(8));
    // Most tables walk adjacent fields in address order. Collapse those runs
    // before storing every record; only backward windows need the final
    // sort and union. Otherwise the collected union is already disjoint.
    let mut push = |range: (usize, usize)| {
        if let Some(last) = windows.last_mut() {
            if range.0 < last.0 {
                ordered = false;
            } else if range.0 <= last.1 {
                last.1 = last.1.max(range.1);
                return;
            }
        }
        // Fragmented tables grow once to their original worst-case bound.
        if windows.len() == windows.capacity() {
            windows.reserve_exact(max_windows - windows.len());
        }
        windows.push(range);
    };
    for relocation in relocations {
        let (offset, rtype, addend) = relocation?;
        saw_sizes |= arch == Arch::X86_64 && matches!(rtype, R_X86_64_SIZE32 | R_X86_64_SIZE64);
        let offset = usize::try_from(offset).ok()?;
        if alloc && arch == Arch::Riscv64 && rtype == R_RISCV_ALIGN {
            let end = usize::try_from(addend)
                .ok()
                .and_then(|padding| offset.checked_add(padding))
                .filter(|&end| end <= section_len)?;
            if end > offset {
                push((offset, end));
            }
            continue;
        }
        let riscv_alloc = alloc && arch == Arch::Riscv64;
        let exact = if alloc && arch == Arch::Ppc64 {
            Some(bald_elf_ppc64::patch::window(rtype, offset, section_len))
        } else if alloc && arch == Arch::X86_64 {
            Some(bald_elf_x86_64::patch_window(rtype, offset, section_len))
        } else {
            None
        };
        if let Some(window) = exact {
            if let Some(range) = window {
                push(range);
            }
            continue;
        }
        let width = if riscv_alloc {
            riscv_alloc_width(rtype)
        } else {
            (!alloc || arch == Arch::X86)
                .then(|| field_width(arch, rtype))
                .flatten()
        };
        push(match width {
            Some(0) => continue,
            Some(10) if riscv_alloc && offset < section_len => {
                (offset, offset.saturating_add(10).min(section_len))
            }
            Some(width) => {
                let end = offset
                    .checked_add(width)
                    .filter(|&end| end <= section_len)?;
                (offset, end)
            }
            None => win_range(offset, section_len),
        });
    }
    *size_relocations |= saw_sizes;
    if ordered {
        return Some(windows);
    }
    windows.sort_unstable();
    // Fingerprints and copy plans need the same union of protected bytes.
    // Coalesce adjacency too: it adds no bytes to the proof or restored range.
    windows.dedup_by(|current, previous| {
        if current.0 <= previous.1 {
            previous.1 = previous.1.max(current.1);
            true
        } else {
            false
        }
    });
    Some(windows)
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
                    let enc =
                        bald_eh_frame_read::augmentation::parse_cie_fde_enc(sec.get(cie..)?, 8)
                            .ok()?;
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
            fdes.push(FdeRec {
                in_off,
                len: record_len,
            });
        }
    }
    Some(EhRecords {
        struct_hash: h,
        fdes,
    })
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
    pub patch_windows: Option<Vec<Vec<(usize, usize)>>>,
    /// For each section that IS an SHT_RELA or SHT_CREL table: the section it
    /// relocates, or `None` for non-relocation sections. A rela section's drift is judged by
    /// its TARGET's verdict — a resize validates the rela pairwise.
    pub rela_target: Vec<Option<SectionId>>,
    /// `aggregate_hash` over the `SectionCheck::Aggregate` sections.
    pub aggregate_hash: u64,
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
    fingerprint_keeping(data, true, None, &[], None)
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
    fingerprint_keeping(data, incremental, placed, opaque, None)
}

/// Skip selected body hashes; callers must compare these bytes with a proved
/// output. Structural and relocation-window proofs remain complete.
pub fn fingerprint_for_patch(
    data: &[u8],
    output_compared: &dyn Fn(usize) -> bool,
) -> Option<Fingerprint> {
    fingerprint_keeping(data, true, None, &[], Some(output_compared))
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
            SHT_CREL => bald_elf_crel::decode(data.get(section.file_range(data.len())?)?)
                .ok()?
                .iter()
                .any(|r| sized(r.rtype())),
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
) -> Option<Fingerprint> {
    let view = Elf64View::parse(data).ok()?;
    let arch = Arch::from_machine(view.machine())?;
    // Transcoded tables retain their target payload bytes. New width/order
    // paths are checked for same-size edits by the patch planner. PPC64 code
    // protects relocated instructions; descriptor sections remain opaque.
    if view.object_type() != ET_REL
        || !matches!(
            arch,
            Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64 | Arch::X86 | Arch::Ppc64
        )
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
            FileSpan {
                offset: range.start,
                len: range.len(),
            }
        };
        Some(SectionView {
            sh_type,
            flags: sh.flags(),
            body,
        })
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
                    (section.section_type() == bald_elf_types::SHT_SYMTAB_SHNDX
                        && section.link() as usize == i)
                        .then(|| Some(bytes_of(sec_range(index)?.body)))
                        .flatten()
                })
            });
            let mut h = FNV_OFFSET;
            for (index, e) in bytes_of(sec_range(i)?.body)
                .as_chunks::<24>()
                .0
                .iter()
                .enumerate()
            {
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
                    branch_target =
                        branches::target(view, data, arch, section, e[4] & 15, rd_u64(e, 8)?)?;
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
    let mut size_relocations = false;
    let mut branch_hash = FNV_OFFSET;
    let mut eh = None;
    let mut eh_count = 0;
    let mut secs = Vec::with_capacity(shnum);
    let mut patch_windows = output_compared.map(|_| Vec::with_capacity(shnum));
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
            && opaque
                .binary_search(&SectionId::from_usize_unchecked(i))
                .is_err()
            && !(arch == Arch::Ppc64 && name == b".opd");
        let debug = name.starts_with(b".debug_") || name.starts_with(b".zdebug_");
        let mut check = match placed {
            None => SectionCheck::Hashed,
            Some(placed) if eligible && placed(i) => SectionCheck::Output,
            Some(_) if eligible && comdat[i] && !debug => SectionCheck::Ignored,
            Some(_)
                if !eligible
                    && symtab_idx.is_none_or(|symtab| symtab.index() != i)
                    && name != b".eh_frame" =>
            {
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
        } else {
            probe_hash(bytes)
        };
        let mut rela = None;
        let (winhash, windows) = if let Some(rela_idx) = rela_idx.filter(|_| section.body.len > 0) {
            let table = sec_range(rela_idx.index())?;
            let alloc = section.flags & SHF_ALLOC != 0;
            let len = section.body.len;
            let windows = if table.sh_type == SHT_CREL {
                // The cache keeps decoded records only when it snapshots them.
                let relas = decode_crel(bytes_of(table.body))?;
                let pairs = relas
                    .iter()
                    .map(|r| Some((r.r_offset, r.r_info as u32, r.r_addend as u64)));
                let windows = windows_of(arch, pairs, len, alloc, &mut size_relocations)?;
                branch_hash = branches::extend(
                    branch_hash,
                    arch,
                    i,
                    section.flags,
                    bytes,
                    relas.iter().copied(),
                );
                rela = keep_decoded.then(|| RelaRecords::from_crel(&relas));
                windows
            } else {
                branch_hash = branches::extend(
                    branch_hash,
                    arch,
                    i,
                    section.flags,
                    bytes,
                    bytes_of(table.body)
                        .as_chunks::<24>()
                        .0
                        .iter()
                        .map(|r| Rela {
                            r_offset: rd_u64(r, 0).unwrap(),
                            r_info: rd_u64(r, 8).unwrap(),
                            r_addend: rd_u64(r, 16).unwrap() as i64,
                        }),
                );
                rela = Some(RelaRecords::File(table.body));
                relocation_windows_tracking(
                    arch,
                    bytes_of(table.body),
                    len,
                    alloc,
                    &mut size_relocations,
                )?
            };
            let mut h = FNV_OFFSET;
            for &(lo, hi) in &windows {
                h = mix_bytes(h ^ (lo as u64), &bytes[lo..hi]);
            }
            (h, windows)
        } else {
            (0, Vec::new())
        };
        if let Some(retained) = &mut patch_windows {
            retained.push(windows);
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
    Some(Fingerprint {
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
        rela_target,
    })
}
