use bald_elf::Arch;

use bald_binary_read::read_u64_le as rd_u64;
use bald_elf64_view::SectionHeader;
use bald_input_types::SectionId;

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
pub fn drift_eligible(sh_type: u32, sh_flags: u64, name: &[u8]) -> bool {
    const SHT_SYMTAB_: u32 = 2;
    const SHT_STRTAB_: u32 = 3;
    const SHT_REL_: u32 = 9;
    const SHT_GROUP_: u32 = 17;
    const SHT_NOTE_: u32 = 7;
    const SHF_MERGE_: u64 = 0x10;
    const SHF_COMPRESSED_: u64 = 0x800;
    !(matches!(sh_type, SHT_SYMTAB_ | SHT_STRTAB_ | SHT_RELA_ | SHT_REL_ | SHT_GROUP_ | SHT_NOTE_)
        || sh_type >= 0x6000_0000 // OS/processor metadata: profiles, address significance, attributes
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

pub fn fnv1a_bytes(mut h: u64, bytes: &[u8]) -> u64 {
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
pub fn section_name_or_empty<'a>(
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
    // handle: riscv and LoongArch relaxation delete bytes, and ELFCLASS32
    // inputs arrive widened, so their cached fingerprint would describe a
    // file that is not on disk. ppc64 rewrites instructions around calls and
    // TLS sequences depending on what they reach, which a fixed-slot patch
    // cannot revisit.
    if view.object_type() != 1
        || arch.is_riscv()
        || arch.is_loongarch()
        || arch.is_32bit()
        || arch == Arch::Ppc64
        || arch.big_endian()
    {
        return None;
    }
    let shnum = view.section_count();
    let sec_range = |i: usize| -> Option<SectionView> {
        let sh = view.section(i)?;
        let sh_type = sh.section_type();
        // Fixed-record relocation transplant cannot patch variable-length CREL.
        // Fall back to a full link instead of treating relocation bytes as data.
        if sh_type == 0x4000_0014 {
            return None;
        }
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
