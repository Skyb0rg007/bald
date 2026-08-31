use bald_elf::Arch;

use bald_binary_read::{read_u32_le as rd_u32, read_u64_le as rd_u64};
use bald_elf64_view::SectionHeader;
use bald_input_cache_types::{FdeOutputSlot, SectionCopyRecord, SymbolSlot};
use bald_input_types::{DynamicSymbolId, SectionId, SymbolId, SymbolTableId};

pub fn probe_hash(bytes: &[u8]) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01B3;
    let rd = |w: &[u8]| rd_u64(w, 0).unwrap();
    let mut h: [u64; 3] = [
        0x243F_6A88_85A3_08D3,
        0x1319_8A2E_0370_7344,
        0xA409_3822_299F_31D0,
    ];
    let mut triples = bytes.chunks_exact(24);
    for t in &mut triples {
        h[0] = (h[0] ^ rd(&t[0..8])).wrapping_mul(PRIME);
        h[1] = (h[1] ^ rd(&t[8..16])).wrapping_mul(PRIME);
        h[2] = (h[2] ^ rd(&t[16..24])).wrapping_mul(PRIME);
    }
    let rem = triples.remainder();
    let mut lane = 0;
    let mut off = 0;
    while off + 8 <= rem.len() {
        h[lane] = (h[lane] ^ rd(&rem[off..off + 8])).wrapping_mul(PRIME);
        off += 8;
        lane += 1;
    }
    if off < rem.len() {
        let mut buf = [0u8; 8];
        buf[..rem.len() - off].copy_from_slice(&rem[off..]);
        h[lane] = (h[lane] ^ rd_u64(&buf, 0).unwrap()).wrapping_mul(PRIME);
    }
    let mut acc = bytes.len() as u64;
    for lane in h {
        acc = (acc ^ lane).wrapping_mul(PRIME);
        acc ^= acc >> 32;
    }
    acc
}

/// Window a relocation may have rewritten: relaxations touch a few bytes
/// before the reloc (opcode/modrm rewrites reach back 4; TLS sequences 8
/// is safe) and up to 16 after (12-byte TLS rewrite + trailing imm32).
pub fn win_range(off: usize, len: usize) -> (usize, usize) {
    (
        off.saturating_sub(8).min(len),
        (off.saturating_add(16)).min(len),
    )
}

const SHT_RELA_: u32 = 4;
const SHT_NOBITS_: u32 = 8;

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
fn drift_eligible(sh_type: u32, sh_flags: u64, name: &[u8]) -> bool {
    const SHT_SYMTAB_: u32 = 2;
    const SHT_STRTAB_: u32 = 3;
    const SHT_REL_: u32 = 9;
    const SHT_GROUP_: u32 = 17;
    const SHT_NOTE_: u32 = 7;
    const SHF_MERGE_: u64 = 0x10;
    const SHF_COMPRESSED_: u64 = 0x800;
    !(matches!(sh_type, SHT_SYMTAB_ | SHT_STRTAB_ | SHT_RELA_ | SHT_REL_ | SHT_GROUP_ | SHT_NOTE_)
        || sh_type >= 0x7000_0000 // processor-specific (attributes etc.)
        || sh_flags & (SHF_MERGE_ | SHF_COMPRESSED_) != 0
        || name == b".eh_frame")
}

pub struct SecFp {
    pub sechash: u64,
    pub winhash: u64,
    pub eligible: bool,
    /// True iff the layout pads this section to its incremental slot.
    pub pad: bool,
    /// File range of the section's bytes (zero-length for NOBITS/empty).
    pub body: FileSpan,
    /// File range of the section's SHT_RELA table, if any.
    pub rela: Option<FileSpan>,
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
    /// record — plus each CIE's full bytes. FDE bodies may drift freely
    /// (pc_range, CFI advance deltas, padding): the patch copies them
    /// wholesale and restores the linker-written fields. Anything
    /// structural must be byte-stable or the section is opaque.
    pub struct_hash: u64,
    pub fdes: Vec<FdeRec>,
}

#[repr(C)]
pub struct EhRecords {
    pub struct_hash: u64,
    pub fdes: Vec<FdeRec>,
}

const _: [(); std::mem::size_of::<(u64, Vec<FdeRec>)>()] = [(); std::mem::size_of::<EhRecords>()];

/// Minimal .eh_frame walk: record boundaries and kinds only. The output's
/// FDE bytes are the input's verbatim except the CIE-pointer field and
/// relocated fields, so the patcher never needs to interpret DWARF —
/// anything surprising returns None and the section is treated as opaque
/// (drift -> full link).
pub fn eh_records(sec: &[u8]) -> Option<EhRecords> {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    let mut fdes = Vec::new();
    for entry in bald_eh_frame_read::records(sec) {
        let record = match entry.ok()? {
            bald_eh_frame_read::Entry::Terminator { .. } => break,
            bald_eh_frame_read::Entry::Record(record) => record,
        };
        if record.format() != bald_eh_frame_read::Format::Dwarf32 {
            return None;
        }
        let pos = record.offset();
        let end = record.end();
        let in_off = u32::try_from(pos).ok()?;
        let record_len = u32::try_from(record.total_len()).ok()?;
        let is_cie = record.is_cie();
        h = fnv1a_bytes(h ^ (pos as u64) ^ ((end as u64) << 32), &[is_cie as u8]);
        if is_cie {
            h = fnv1a_bytes(h, record.bytes());
        } else {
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
    pub shdr_hash: u64,
    pub strtab_hash: u64,
    /// Symtab hash with every entry's st_size field zeroed: st_size is the
    /// one symtab field a pure body edit changes (the function's size), so
    /// it is compared per symbol instead.
    pub masked_symtab_hash: u64,
    /// Section index of the symtab, when the input has one.
    pub symtab_idx: Option<SectionId>,
    /// Every symbol's st_size, saturated to u32.
    pub sym_sizes: Vec<u32>,
    /// The (single) .eh_frame section's patchable view, when parseable.
    pub eh: Option<EhFp>,
    pub secs: Vec<SecFp>,
    /// For each section that IS an SHT_RELA table: the section it
    /// relocates, or `None` for non-relocation sections. A rela section's drift is judged by
    /// its TARGET's verdict — a resize validates the rela pairwise.
    pub rela_target: Vec<Option<SectionId>>,
}

pub fn sorted_rela_offsets(rela_bytes: &[u8]) -> Option<Vec<usize>> {
    let mut offs: Vec<usize> = rela_bytes
        .chunks_exact(24)
        .map(|record| usize::try_from(rd_u64(record, 0)?).ok())
        .collect::<Option<_>>()?;
    offs.sort_unstable();
    Some(offs)
}

fn fnv1a_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[repr(C)]
struct SectionView {
    sh_type: u32,
    flags: u64,
    body: FileSpan,
}

const _: [(); std::mem::size_of::<(u32, u64, usize, usize)>()] =
    [(); std::mem::size_of::<SectionView>()];

#[inline(always)]
fn section_name_or_empty<'a>(
    view: bald_elf64_view::Elf64View<'a>,
    section: SectionHeader<'a>,
) -> &'a [u8] {
    view.section_name(section).unwrap_or(b"")
}

/// Checked zero-copy section walk (no ObjectFile). Returns `None` on anything
/// malformed or non-ET_REL, or on riscv (whose relaxation deletes bytes and
/// breaks the fixed-slot patch model). The cached
/// architecture is compared explicitly before any patch judgment, and the
/// relocation transplant / eh_frame allowlists below are architecture-aware.
pub fn fingerprint(data: &[u8]) -> Option<Fingerprint> {
    let view = bald_elf64_view::Elf64View::parse(data).ok()?;
    let arch = Arch::from_machine(view.machine())?;
    // Not ET_REL, or an architecture the in-place patch path does not
    // handle: riscv relaxation deletes bytes, and i386 arrives here widened
    // from ELF32, so its cached fingerprint would describe a file that is
    // not on disk.
    if view.object_type() != 1 || matches!(arch, Arch::Riscv64 | Arch::X86) {
        return None;
    }
    let shnum = view.section_count();
    let sec_range = |i: usize| -> Option<SectionView> {
        let sh = view.section(i)?;
        let sh_type = sh.section_type();
        let flags = sh.flags();
        if sh_type == SHT_NOBITS_ {
            return Some(SectionView {
                sh_type,
                flags,
                body: FileSpan { offset: 0, len: 0 },
            });
        }
        let range = sh.file_range(data.len())?;
        Some(SectionView {
            sh_type,
            flags,
            body: FileSpan {
                offset: range.start,
                len: range.len(),
            },
        })
    };
    // The symtab: its strtab's hash, a masked (st_size-zeroed) entry hash,
    // and the per-symbol sizes for the drift check.
    let mut strtab_hash = 0u64;
    let mut masked_symtab_hash = 0u64;
    let mut symtab_idx = None;
    let mut sym_sizes: Vec<u32> = Vec::new();
    for i in 0..shnum {
        let sh = view.section(i)?;
        if sh.section_type() == 2 {
            symtab_idx = Some(SectionId::from_usize_unchecked(i));
            let link = sh.link() as usize;
            if link < shnum {
                let span = sec_range(link)?.body;
                strtab_hash = probe_hash(&data[span.offset..span.offset + span.len]);
            }
            let span = sec_range(i)?.body;
            let mut h = 0xCBF2_9CE4_8422_2325u64;
            for e in data[span.offset..span.offset + span.len].chunks_exact(24) {
                h = fnv1a_bytes(h, &e[0..16]); // name, info, other, shndx, value
                let size = rd_u64(e, 16)?;
                sym_sizes.push(size.min(u32::MAX as u64) as u32);
            }
            masked_symtab_hash = h;
            break;
        }
    }
    // Rela targets: rela_for[i] = index of the SHT_RELA section whose
    // sh_info names section i, and the reverse map.
    let mut rela_for: Vec<Option<SectionId>> = vec![None; shnum];
    let mut rela_target: Vec<Option<SectionId>> = vec![None; shnum];
    for (i, target) in rela_target.iter_mut().enumerate() {
        let sh = view.section(i)?;
        if sh.section_type() == SHT_RELA_ {
            let info = sh.info() as usize;
            if info < shnum {
                rela_for[info] = Some(SectionId::from_usize_unchecked(i));
                *target = Some(SectionId::from_usize_unchecked(info));
            }
        }
    }
    let mut secs = Vec::with_capacity(shnum);
    for (i, &rela_idx) in rela_for.iter().enumerate() {
        let sh = view.section(i)?;
        let section = sec_range(i)?;
        let bytes = &data[section.body.offset..section.body.offset + section.body.len];
        let sechash = if section.body.len == 0 {
            0
        } else {
            probe_hash(bytes)
        };
        let mut rela = None;
        let winhash = if let Some(rela_idx) = rela_idx.filter(|_| section.body.len > 0) {
            let rela_span = sec_range(rela_idx.index())?.body;
            rela = Some(rela_span);
            let mut h = 0xCBF2_9CE4_8422_2325u64;
            for o in sorted_rela_offsets(&data[rela_span.offset..rela_span.offset + rela_span.len])?
            {
                let (lo, hi) = win_range(o, section.body.len);
                h = fnv1a_bytes(h ^ (o as u64), &bytes[lo..hi]);
            }
            h
        } else {
            0
        };
        secs.push(SecFp {
            sechash,
            winhash,
            eligible: drift_eligible(
                section.sh_type,
                section.flags,
                section_name_or_empty(view, sh),
            ),
            // Mirrors the layout's incremental_pad_eligible exactly: the out
            // name starts with ".text" iff the input name does (output_name
            // either collapses ".text.*" to ".text" or keeps the input name
            // verbatim), so this input-side predicate identifies precisely
            // the sections the layout padded to a slot. Size drift is only
            // sound where that slack actually exists.
            pad: section.sh_type == 1
                && section.flags & 4 != 0
                && section_name_or_empty(view, sh).starts_with(b".text"),
            body: section.body,
            rela,
        });
    }
    // Masked section-header hash: EXCLUDES each entry's sh_offset and
    // sh_size (bytes 24..40) so a size-drifting section — which shifts its
    // own size and every later section's file offset — doesn't change the
    // hash. Sizes are compared explicitly per section instead; everything
    // else (names, types, flags, links, alignments, entsizes, the section
    // COUNT) must still match exactly.
    let mut sh = 0xCBF2_9CE4_8422_2325u64;
    for e in view.section_table_bytes().chunks_exact(64) {
        sh = fnv1a_bytes(sh, &e[0..24]);
        sh = fnv1a_bytes(sh, &e[40..64]);
    }
    // The .eh_frame section (exactly one, named exactly): record layout.
    let mut eh = None;
    let mut eh_count = 0;
    for i in 0..shnum {
        let sh = view.section(i)?;
        if section_name_or_empty(view, sh) == b".eh_frame" {
            eh_count += 1;
            let section = sec_range(i)?;
            if section.sh_type != 1 || section.body.len == 0 {
                continue;
            }
            if let Some(records) =
                eh_records(&data[section.body.offset..section.body.offset + section.body.len])
            {
                eh = Some(EhFp {
                    shndx: SectionId::from_usize_unchecked(i),
                    struct_hash: records.struct_hash,
                    fdes: records.fdes,
                });
            }
        }
    }
    if eh_count > 1 {
        eh = None; // multiple .eh_frame sections: treat as opaque
    }
    Some(Fingerprint {
        arch,
        shdr_hash: sh,
        strtab_hash,
        masked_symtab_hash,
        symtab_idx,
        sym_sizes,
        eh,
        secs,
        rela_target,
    })
}

/// Patch blob v2: header (u32 nsec, u32 njobs, u64 masked_shdr_hash,
/// u64 strtab_hash, u8 incremental, u8 flags+arch, pad to 32), then flags u8[nsec]
/// (bit0 eligible) pad8, sizes u32[nsec] pad8, sechash u64[nsec],
/// winhash u64[nsec], rela_off u32[nsec] pad8 (blob-relative, 0 = no
/// snapshot), rela_len u32[nsec] pad8, jobs (u32 shndx, u32 pad,
/// u64 out_off, u64 size), then 8-aligned rela snapshots. Snapshots are
/// recorded only for eligible sections under --incremental: the
/// size-drift patcher needs the OLD relocation records (offsets, infos,
/// addends) to transplant values, and the old object is gone by then.
const PATCH_BLOB_HEADER_LEN: usize = 80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PatchBlobHeader {
    section_count: usize,
    job_count: usize,
    shdr_hash: u64,
    strtab_hash: u64,
    incremental: bool,
    has_dynsym: bool,
    arch: Arch,
    symtab_idx: Option<SectionId>,
    symbol_size_count: usize,
    symtab_slot_count: usize,
    out_symtab_off: u64,
    dynsym_slot_count: usize,
    masked_symtab_hash: u64,
    eh_struct_hash: u64,
    eh_shndx: Option<SectionId>,
    fde_count: usize,
    out_dynsym_off: u64,
}

impl PatchBlobHeader {
    fn decode(blob: &[u8]) -> Option<Self> {
        let mut cursor = bald_binary_read::Cursor::new(blob.get(..PATCH_BLOB_HEADER_LEN)?);
        let section_count = cursor.read_u32_le()? as usize;
        let job_count = cursor.read_u32_le()? as usize;
        let shdr_hash = cursor.read_u64_le()?;
        let strtab_hash = cursor.read_u64_le()?;
        let incremental = cursor.read_u8()? != 0;
        let flags = cursor.read_u8()?;
        let arch = match flags >> 1 {
            1 => Arch::X86_64,
            2 => Arch::Aarch64,
            _ => return None,
        };
        let symtab_idx = match cursor.read_u16_le()? {
            u16::MAX => None,
            index => Some(SectionId::from_u32(index as u32)),
        };
        let symbol_size_count = cursor.read_u32_le()? as usize;
        let symtab_slot_count = cursor.read_u32_le()? as usize;
        let out_symtab_off = cursor.read_u64_le()?;
        let dynsym_slot_count = cursor.read_u32_le()? as usize;
        let masked_symtab_hash = cursor.read_u64_le()?;
        let eh_struct_hash = cursor.read_u64_le()?;
        let eh_shndx = match cursor.read_u32_le()? {
            u32::MAX => None,
            index => Some(SectionId::from_u32(index)),
        };
        let fde_count = cursor.read_u32_le()? as usize;
        let out_dynsym_off = cursor.read_u64_le()?;
        cursor.is_done().then_some(Self {
            section_count,
            job_count,
            shdr_hash,
            strtab_hash,
            incremental,
            has_dynsym: flags & 1 != 0,
            arch,
            symtab_idx,
            symbol_size_count,
            symtab_slot_count,
            out_symtab_off,
            dynsym_slot_count,
            masked_symtab_hash,
            eh_struct_hash,
            eh_shndx,
            fde_count,
            out_dynsym_off,
        })
    }

    fn encode(self) -> [u8; PATCH_BLOB_HEADER_LEN] {
        let mut bytes = [0u8; PATCH_BLOB_HEADER_LEN];
        let mut offset = 0usize;
        macro_rules! put {
            ($value:expr) => {{
                let encoded = $value.to_le_bytes();
                let end = offset + encoded.len();
                bytes[offset..end].copy_from_slice(&encoded);
                offset = end;
            }};
        }
        put!(self.section_count as u32);
        put!(self.job_count as u32);
        put!(self.shdr_hash);
        put!(self.strtab_hash);
        bytes[offset] = self.incremental as u8;
        offset += 1;
        let arch_tag = match self.arch {
            Arch::X86_64 => 1,
            Arch::Aarch64 => 2,
            Arch::Riscv64 | Arch::X86 => {
                unreachable!("only x86-64 and aarch64 fingerprints are written")
            }
        };
        bytes[offset] = self.has_dynsym as u8 | arch_tag << 1;
        offset += 1;
        let symtab_idx = self
            .symtab_idx
            .and_then(|section| u16::try_from(section.get()).ok())
            .unwrap_or(u16::MAX);
        put!(symtab_idx);
        put!(self.symbol_size_count as u32);
        put!(self.symtab_slot_count as u32);
        put!(self.out_symtab_off);
        put!(self.dynsym_slot_count as u32);
        put!(self.masked_symtab_hash);
        put!(self.eh_struct_hash);
        put!(self.eh_shndx.map_or(u32::MAX, SectionId::get));
        put!(self.fde_count as u32);
        put!(self.out_dynsym_off);
        debug_assert_eq!(offset, PATCH_BLOB_HEADER_LEN);
        bytes
    }
}

#[derive(Clone, Copy)]
pub struct PatchBlobInputs<'a> {
    pub fingerprint: &'a Fingerprint,
    pub jobs: &'a [SectionCopyRecord],
    pub symtab_slots: &'a [SymbolSlot<SymbolTableId>],
    pub dynsym_slots: &'a [SymbolSlot<DynamicSymbolId>],
    pub fde_slots: &'a [FdeOutputSlot],
    pub incremental: bool,
    pub data: &'a [u8],
    pub has_dynsym: bool,
    pub symtab_off: u64,
    pub dynsym_off: u64,
}

#[derive(Clone, Copy)]
struct PatchBlobLayout {
    flags: usize,
    sizes: usize,
    section_hashes: usize,
    window_hashes: usize,
    relocation_offsets: usize,
    relocation_lengths: usize,
    symbol_sizes: usize,
    symtab_slots: usize,
    dynsym_slots: usize,
    fdes: usize,
    jobs: usize,
    snapshots: usize,
    encoded_len: usize,
}

/// A patch-blob writer coupled to the exact validated wire layout it sized.
/// The input slices, wire-width checks, snapshot bounds, and region offsets
/// cannot diverge between a separate sizing pass and emission.
#[derive(Clone, Copy)]
pub struct PatchBlobPlan<'a> {
    input: PatchBlobInputs<'a>,
    header: PatchBlobHeader,
    layout: PatchBlobLayout,
}

impl<'a> PatchBlobPlan<'a> {
    pub fn new(input: PatchBlobInputs<'a>) -> Option<Self> {
        let PatchBlobInputs {
            fingerprint: fp,
            jobs,
            symtab_slots,
            dynsym_slots,
            incremental,
            data,
            has_dynsym,
            symtab_off,
            dynsym_off,
            ..
        } = input;
        let nsec = fp.secs.len();
        let nsyms = if incremental { fp.sym_sizes.len() } else { 0 };
        let eh = fp.eh.as_ref().filter(|_| incremental);
        let nfdes = eh.map_or(0, |value| value.fdes.len());
        for count in [
            nsec,
            nsyms,
            symtab_slots.len(),
            dynsym_slots.len(),
            nfdes,
            jobs.len(),
        ] {
            u32::try_from(count).ok()?;
        }
        if !matches!(fp.arch, Arch::X86_64 | Arch::Aarch64)
            || fp
                .symtab_idx
                .is_some_and(|section| section.get() >= u32::from(u16::MAX))
            || fp
                .secs
                .iter()
                .any(|section| u32::try_from(section.body.len).is_err())
        {
            return None;
        }

        let mut snapshot_len = 0usize;
        if incremental {
            for span in fp
                .secs
                .iter()
                .filter_map(|section| section.rela.filter(|_| section.eligible))
            {
                u32::try_from(span.len).ok()?;
                let end = span.offset.checked_add(span.len)?;
                data.get(span.offset..end)?;
                snapshot_len = snapshot_len.checked_add(span.len.checked_next_multiple_of(8)?)?;
            }
        }

        fn take(cursor: &mut usize, len: usize) -> Option<usize> {
            let start = *cursor;
            *cursor = start.checked_add(len)?;
            Some(start)
        }
        let mut cursor = PATCH_BLOB_HEADER_LEN;
        let flags = take(&mut cursor, nsec.checked_next_multiple_of(8)?)?;
        let u32_sections = nsec.checked_mul(4)?.checked_next_multiple_of(8)?;
        let sizes = take(&mut cursor, u32_sections)?;
        let section_hashes = take(&mut cursor, nsec.checked_mul(8)?)?;
        let window_hashes = take(&mut cursor, nsec.checked_mul(8)?)?;
        let relocation_offsets = take(&mut cursor, u32_sections)?;
        let relocation_lengths = take(&mut cursor, u32_sections)?;
        let symbol_sizes = take(
            &mut cursor,
            nsyms.checked_mul(4)?.checked_next_multiple_of(8)?,
        )?;
        let symtab_slots_offset = take(&mut cursor, symtab_slots.len().checked_mul(8)?)?;
        let dynsym_slots_offset = take(&mut cursor, dynsym_slots.len().checked_mul(8)?)?;
        let fdes = take(&mut cursor, nfdes.checked_mul(16)?)?;
        let jobs_offset = take(&mut cursor, jobs.len().checked_mul(24)?)?;
        cursor = cursor.checked_next_multiple_of(8)?;
        let snapshots = take(&mut cursor, snapshot_len)?;
        if cursor > u32::MAX as usize {
            return None;
        }
        let header = PatchBlobHeader {
            section_count: nsec,
            job_count: jobs.len(),
            shdr_hash: fp.shdr_hash,
            strtab_hash: fp.strtab_hash,
            incremental,
            has_dynsym,
            arch: fp.arch,
            symtab_idx: fp.symtab_idx,
            symbol_size_count: nsyms,
            symtab_slot_count: symtab_slots.len(),
            out_symtab_off: symtab_off,
            dynsym_slot_count: dynsym_slots.len(),
            masked_symtab_hash: fp.masked_symtab_hash,
            eh_struct_hash: eh.map_or(0, |value| value.struct_hash),
            eh_shndx: eh.map(|value| value.shndx),
            fde_count: nfdes,
            out_dynsym_off: dynsym_off,
        };
        Some(Self {
            input,
            header,
            layout: PatchBlobLayout {
                flags,
                sizes,
                section_hashes,
                window_hashes,
                relocation_offsets,
                relocation_lengths,
                symbol_sizes,
                symtab_slots: symtab_slots_offset,
                dynsym_slots: dynsym_slots_offset,
                fdes,
                jobs: jobs_offset,
                snapshots,
                encoded_len: cursor,
            },
        })
    }

    pub fn encoded_len(self) -> usize {
        self.layout.encoded_len
    }

    pub fn encode_into(self, buf: &mut [u8]) -> Option<()> {
        if buf.len() != self.layout.encoded_len {
            return None;
        }
        let write = |buf: &mut [u8], offset: usize, bytes: &[u8]| -> Option<()> {
            let end = offset.checked_add(bytes.len())?;
            buf.get_mut(offset..end)?.copy_from_slice(bytes);
            Some(())
        };
        let &PatchBlobInputs {
            fingerprint: fp,
            jobs,
            symtab_slots,
            dynsym_slots,
            fde_slots,
            incremental,
            data,
            has_dynsym: _,
            symtab_off: _,
            dynsym_off: _,
        } = &self.input;
        let nsyms = if incremental { fp.sym_sizes.len() } else { 0 };
        write(buf, 0, &self.header.encode())?;
        for (i, s) in fp.secs.iter().enumerate() {
            *buf.get_mut(self.layout.flags.checked_add(i)?)? =
                s.eligible as u8 | (s.pad as u8) << 1;
        }
        for (i, section) in fp.secs.iter().enumerate() {
            write(
                buf,
                self.layout.sizes.checked_add(i.checked_mul(4)?)?,
                &(section.body.len as u32).to_le_bytes(),
            )?;
        }
        for (i, section) in fp.secs.iter().enumerate() {
            write(
                buf,
                self.layout.section_hashes.checked_add(i.checked_mul(8)?)?,
                &section.sechash.to_le_bytes(),
            )?;
        }
        for (i, section) in fp.secs.iter().enumerate() {
            write(
                buf,
                self.layout.window_hashes.checked_add(i.checked_mul(8)?)?,
                &section.winhash.to_le_bytes(),
            )?;
        }
        for (i, &sz) in fp.sym_sizes.iter().take(nsyms).enumerate() {
            write(
                buf,
                self.layout.symbol_sizes.checked_add(i.checked_mul(4)?)?,
                &sz.to_le_bytes(),
            )?;
        }
        for (i, &slot) in symtab_slots.iter().enumerate() {
            let offset = self.layout.symtab_slots.checked_add(i.checked_mul(8)?)?;
            write(buf, offset, &slot.input.get().to_le_bytes())?;
            write(
                buf,
                offset.checked_add(4)?,
                &slot.output.get().to_le_bytes(),
            )?;
        }
        for (i, &slot) in dynsym_slots.iter().enumerate() {
            let offset = self.layout.dynsym_slots.checked_add(i.checked_mul(8)?)?;
            write(buf, offset, &slot.input.get().to_le_bytes())?;
            write(
                buf,
                offset.checked_add(4)?,
                &slot.output.get().to_le_bytes(),
            )?;
        }
        if let Some(eh) = fp.eh.as_ref().filter(|_| incremental) {
            for (i, f) in eh.fdes.iter().enumerate() {
                // Where this FDE landed in the output, when its function survived.
                let out_off = fde_slots
                    .iter()
                    .find(|slot| slot.input_offset == f.in_off)
                    .map_or(u64::MAX, |slot| slot.output_offset);
                let offset = self.layout.fdes.checked_add(i.checked_mul(16)?)?;
                write(buf, offset, &f.in_off.to_le_bytes())?;
                write(buf, offset.checked_add(4)?, &f.len.to_le_bytes())?;
                write(buf, offset.checked_add(8)?, &out_off.to_le_bytes())?;
            }
        }
        for (i, job) in jobs.iter().enumerate() {
            let offset = self.layout.jobs.checked_add(i.checked_mul(24)?)?;
            write(buf, offset, &job.section.get().to_le_bytes())?;
            write(
                buf,
                offset.checked_add(8)?,
                &job.output_offset.to_le_bytes(),
            )?;
            write(buf, offset.checked_add(16)?, &job.size.to_le_bytes())?;
        }
        let mut snapshot_offset = self.layout.snapshots;
        for (i, s) in fp.secs.iter().enumerate() {
            let (ro, rl) = match (incremental && s.eligible, s.rela) {
                (true, Some(span)) => {
                    let input_end = span.offset.checked_add(span.len)?;
                    write(buf, snapshot_offset, data.get(span.offset..input_end)?)?;
                    let here = snapshot_offset;
                    snapshot_offset =
                        snapshot_offset.checked_add(span.len.checked_next_multiple_of(8)?)?;
                    (here as u32, span.len as u32)
                }
                _ => (0, 0),
            };
            write(
                buf,
                self.layout
                    .relocation_offsets
                    .checked_add(i.checked_mul(4)?)?,
                &ro.to_le_bytes(),
            )?;
            write(
                buf,
                self.layout
                    .relocation_lengths
                    .checked_add(i.checked_mul(4)?)?,
                &rl.to_le_bytes(),
            )?;
        }
        (snapshot_offset == self.layout.encoded_len).then_some(())
    }
}

/// A stored FDE record: input boundaries plus where it landed in the output.
pub struct FdeBlobRec {
    pub in_off: u32,
    pub len: u32,
    /// Output file offset of the FDE record, or `None` when it was not emitted.
    pub out_off: Option<u64>,
}

pub struct PatchBlobView<'a> {
    pub arch: Arch,
    pub shdr_hash: u64,
    pub strtab_hash: u64,
    pub incremental: bool,
    pub has_dynsym: bool,
    pub symtab_idx: Option<SectionId>,
    pub masked_symtab_hash: u64,
    pub out_symtab_off: u64,
    /// Output file offset of the dynsym (0 = none recorded).
    pub out_dynsym_off: u64,
    /// input symbol index -> output dynsym entry index (exported syms only)
    pub dynsym_slots: rustc_hash::FxHashMap<SymbolId, DynamicSymbolId>,
    pub eh_struct_hash: u64,
    pub eh_shndx: Option<SectionId>,
    pub fdes: Vec<FdeBlobRec>,
    pub sym_sizes: Vec<u32>,
    /// Blob-relative offset of sym_sizes[0], for commit repairs.
    sym_size_off: usize,
    /// input symbol index -> output symtab entry index
    pub sym_slots: rustc_hash::FxHashMap<SymbolId, SymbolTableId>,
    pub flags: &'a [u8],
    pub sizes: Vec<u32>,
    sechash_off: usize, // blob-relative offset of sechash[0]
    pub sechash: Vec<u64>,
    pub winhash: Vec<u64>,
    /// blob-relative (offset, len) of each section's rela snapshot; (0,0)
    /// when absent.
    rela_snap: Vec<(u32, u32)>,
    /// shndx -> (out_off, size)
    pub jobs: rustc_hash::FxHashMap<SectionId, (u64, u64)>,
    blob: &'a [u8],
}

pub struct PatchBlobSpan<'a> {
    pub offset: usize,
    pub bytes: &'a [u8],
}

pub struct PatchHashFieldOffsets {
    pub section: usize,
    pub relocation_window: usize,
}

impl PatchBlobView<'_> {
    #[inline]
    pub fn symbol_size_field_offset(&self, symbol: SymbolId) -> Option<usize> {
        (symbol.index() < self.sym_sizes.len())
            .then(|| self.sym_size_off + symbol.index() * std::mem::size_of::<u32>())
    }

    #[inline]
    pub fn hash_field_offsets(&self, section: SectionId) -> Option<PatchHashFieldOffsets> {
        let index = section.index();
        (index < self.sechash.len() && index < self.winhash.len()).then(|| PatchHashFieldOffsets {
            section: self.sechash_off + index * std::mem::size_of::<u64>(),
            relocation_window: self.sechash_off
                + (self.sechash.len() + index) * std::mem::size_of::<u64>(),
        })
    }

    #[inline]
    pub fn relocation_snapshot(&self, section: SectionId) -> Option<PatchBlobSpan<'_>> {
        let &(offset, len) = self.rela_snap.get(section.index())?;
        let offset = offset as usize;
        let bytes = bald_binary_read::slice(self.blob, offset, len as usize)?;
        Some(PatchBlobSpan { offset, bytes })
    }
}

pub fn decode_patch_blob(blob: &[u8]) -> Option<PatchBlobView<'_>> {
    let header = PatchBlobHeader::decode(blob)?;
    let nsec = header.section_count;
    let flags = bald_binary_read::slice(blob, PATCH_BLOB_HEADER_LEN, nsec)?;
    // Every read below must be inside the blob BEFORE it happens: this
    // decoder runs on an on-disk file where torn writes are a fact of
    // life, and a bad length field must read as "no cache", never panic
    // (the coverage-guided fuzzer found exactly that panic here).
    let fits = |o: usize, n: usize| bald_binary_read::range_end(blob, o, n).map(|_| ());
    let mut off = PATCH_BLOB_HEADER_LEN.checked_add(nsec.checked_next_multiple_of(8)?)?;
    let u32_table_len = nsec.checked_mul(4)?;
    fits(off, u32_table_len)?;
    let sizes: Vec<u32> = (0..nsec)
        .map(|i| rd_u32(blob, off + i * 4))
        .collect::<Option<_>>()?;
    off = off
        .checked_add(u32_table_len)?
        .checked_next_multiple_of(8)?;
    let sechash_off = off;
    let u64_table_len = nsec.checked_mul(8)?;
    fits(off, u64_table_len.checked_mul(2)?)?;
    let sechash: Vec<u64> = (0..nsec)
        .map(|i| rd_u64(blob, off + i * 8))
        .collect::<Option<_>>()?;
    off = off.checked_add(u64_table_len)?;
    let winhash: Vec<u64> = (0..nsec)
        .map(|i| rd_u64(blob, off + i * 8))
        .collect::<Option<_>>()?;
    off = off.checked_add(u64_table_len)?;
    let rela_off_pos = off;
    fits(rela_off_pos, u32_table_len)?;
    off = off
        .checked_add(u32_table_len)?
        .checked_next_multiple_of(8)?;
    let rela_len_pos = off;
    fits(rela_len_pos, u32_table_len)?;
    off = off
        .checked_add(u32_table_len)?
        .checked_next_multiple_of(8)?;
    let nsyms = header.symbol_size_count;
    let sym_size_off = off;
    let sym_sizes_len = nsyms.checked_mul(4)?;
    fits(off, sym_sizes_len)?;
    let sym_sizes: Vec<u32> = (0..nsyms)
        .map(|i| rd_u32(blob, off + i * 4))
        .collect::<Option<_>>()?;
    off = off
        .checked_add(sym_sizes_len)?
        .checked_next_multiple_of(8)?;
    let nslots = header.symtab_slot_count;
    fits(off, nslots.checked_mul(8)?)?;
    let mut sym_slots = rustc_hash::FxHashMap::default();
    for _ in 0..nslots {
        sym_slots.insert(
            SymbolId::from_u32(rd_u32(blob, off)?),
            SymbolTableId::from_u32(rd_u32(blob, off + 4)?),
        );
        off += 8;
    }
    let ndynslots = header.dynsym_slot_count;
    fits(off, ndynslots.checked_mul(8)?)?;
    let mut dynsym_slots = rustc_hash::FxHashMap::default();
    for _ in 0..ndynslots {
        dynsym_slots.insert(
            SymbolId::from_u32(rd_u32(blob, off)?),
            DynamicSymbolId::from_u32(rd_u32(blob, off + 4)?),
        );
        off += 8;
    }
    let nfdes = header.fde_count;
    fits(off, nfdes.checked_mul(16)?)?;
    let mut fdes = Vec::with_capacity(nfdes);
    for _ in 0..nfdes {
        let out_off = rd_u64(blob, off + 8)?;
        fdes.push(FdeBlobRec {
            in_off: rd_u32(blob, off)?,
            len: rd_u32(blob, off + 4)?,
            out_off: (out_off != u64::MAX).then_some(out_off),
        });
        off += 16;
    }
    let njobs = header.job_count;
    let mut jobs = rustc_hash::FxHashMap::default();
    for _ in 0..njobs {
        fits(off, 24)?;
        jobs.insert(
            SectionId::from_u32(rd_u32(blob, off)?),
            (rd_u64(blob, off + 8)?, rd_u64(blob, off + 16)?),
        );
        off += 24;
    }
    let rela_snap: Vec<(u32, u32)> = (0..nsec)
        .map(|i| {
            Some((
                rd_u32(blob, rela_off_pos + i * 4)?,
                rd_u32(blob, rela_len_pos + i * 4)?,
            ))
        })
        .collect::<Option<_>>()?;
    for &(ro, rl) in &rela_snap {
        if (ro as usize)
            .checked_add(rl as usize)
            .is_none_or(|e| e > blob.len())
        {
            return None;
        }
    }
    Some(PatchBlobView {
        arch: header.arch,
        shdr_hash: header.shdr_hash,
        strtab_hash: header.strtab_hash,
        incremental: header.incremental,
        has_dynsym: header.has_dynsym,
        symtab_idx: header.symtab_idx,
        masked_symtab_hash: header.masked_symtab_hash,
        out_symtab_off: header.out_symtab_off,
        out_dynsym_off: header.out_dynsym_off,
        dynsym_slots,
        eh_struct_hash: header.eh_struct_hash,
        eh_shndx: header.eh_shndx,
        fdes,
        sym_sizes,
        sym_size_off,
        sym_slots,
        flags,
        sizes,
        sechash_off,
        sechash,
        winhash,
        rela_snap,
        jobs,
        blob,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64(shentsize: u16) -> Vec<u8> {
        let mut data = vec![0; 64 + 2 * 64 + 1];
        data[..6].copy_from_slice(b"\x7fELF\x02\x01");
        data[16..18].copy_from_slice(&(1u16).to_le_bytes());
        data[18..20].copy_from_slice(&(62u16).to_le_bytes());
        data[0x28..0x30].copy_from_slice(&(64u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&shentsize.to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&(2u16).to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&(1u16).to_le_bytes());
        let shstr = 64 + 64;
        data[shstr + 4..shstr + 8].copy_from_slice(&3u32.to_le_bytes());
        data[shstr + 24..shstr + 32].copy_from_slice(&(192u64).to_le_bytes());
        data[shstr + 32..shstr + 40].copy_from_slice(&(1u64).to_le_bytes());
        data
    }

    #[test]
    fn accepts_fixed_width_elf64_section_headers() {
        assert!(fingerprint(&minimal_elf64(64)).is_some());
    }

    #[test]
    fn rejects_wrong_elf64_section_header_size() {
        assert!(fingerprint(&minimal_elf64(32)).is_none());
    }

    #[test]
    fn patch_blob_header_round_trips_typed_fields() {
        let header = PatchBlobHeader {
            section_count: 7,
            job_count: 3,
            shdr_hash: 11,
            strtab_hash: 13,
            incremental: true,
            has_dynsym: true,
            arch: Arch::Aarch64,
            symtab_idx: Some(SectionId::from_u32(2)),
            symbol_size_count: 17,
            symtab_slot_count: 19,
            out_symtab_off: 23,
            dynsym_slot_count: 29,
            masked_symtab_hash: 31,
            eh_struct_hash: 37,
            eh_shndx: Some(SectionId::from_u32(5)),
            fde_count: 41,
            out_dynsym_off: 43,
        };
        let bytes = header.encode();
        assert_eq!(bytes.len(), PATCH_BLOB_HEADER_LEN);
        assert_eq!(PatchBlobHeader::decode(&bytes), Some(header));

        let mut corrupt = bytes;
        corrupt[25] = 0;
        assert_eq!(PatchBlobHeader::decode(&corrupt), None);
    }

    #[test]
    fn patch_blob_decoder_rejects_overflowing_table_counts() {
        let mut blob = vec![0u8; 80];
        blob[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_patch_blob(&blob).is_none());
    }

    #[test]
    fn patch_blob_plan_couples_validation_size_and_encoding() {
        let fingerprint = Fingerprint {
            arch: Arch::X86_64,
            shdr_hash: 11,
            strtab_hash: 13,
            masked_symtab_hash: 17,
            symtab_idx: Some(SectionId::from_u32(1)),
            sym_sizes: vec![19],
            eh: None,
            secs: vec![SecFp {
                sechash: 23,
                winhash: 29,
                eligible: true,
                pad: false,
                body: FileSpan { offset: 0, len: 3 },
                rela: Some(FileSpan { offset: 1, len: 3 }),
            }],
            rela_target: vec![None],
        };
        let data = [0, 1, 2, 3, 4];
        let jobs = [SectionCopyRecord::new(SectionId::from_u32(0), 31, 37)];
        let symtab_slots = [SymbolSlot::new(
            SymbolId::from_u32(0),
            SymbolTableId::from_u32(1),
        )];
        let input = PatchBlobInputs {
            fingerprint: &fingerprint,
            jobs: &jobs,
            symtab_slots: &symtab_slots,
            dynsym_slots: &[],
            fde_slots: &[],
            incremental: true,
            data: &data,
            has_dynsym: false,
            symtab_off: 41,
            dynsym_off: 0,
        };
        let plan = PatchBlobPlan::new(input).unwrap();
        let mut short = vec![0; plan.encoded_len() - 1];
        assert!(plan.encode_into(&mut short).is_none());
        let mut exact = vec![0; plan.encoded_len()];
        plan.encode_into(&mut exact).unwrap();
        let decoded = decode_patch_blob(&exact).unwrap();
        assert_eq!(decoded.shdr_hash, fingerprint.shdr_hash);
        assert_eq!(
            decoded
                .relocation_snapshot(SectionId::from_u32(0))
                .unwrap()
                .bytes,
            &data[1..4]
        );

        let out_of_bounds = PatchBlobInputs {
            data: &data[..2],
            ..input
        };
        assert!(PatchBlobPlan::new(out_of_bounds).is_none());
    }
}
