//! Rebuild and relocate ELF exception-frame sections.

use anyhow::{Context, Result};
use bald_binary_write::{signed32, unsigned32, write_u32_le as write32, write_u64_le as write64};
use bald_elf_abi::Rela;
use bald_elf_types::{
    Arch, R_386_32, R_386_PC32, R_386_PLT32, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_PREL32,
    R_AARCH64_PREL64, R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16,
    R_RISCV_ADD32, R_RISCV_ADD64, R_RISCV_SET6, R_RISCV_SET8, R_RISCV_SET16, R_RISCV_SET32,
    R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32, R_RISCV_SUB64, R_X86_64_16,
    R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32,
};
use bald_error::implementation::{
    integer_context as integer, literal, message, missing, missing_message,
};
use bald_input_cache_state as cache;
use bald_input_cache_types::FdeOutputSlot;
use bald_input_types::{FileRef, InputSectionId, ObjectFile, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::{MERGE_SEC, Placement};
use bald_layout_script_types::{EhFrames, Frag, FragKind};
use bald_layout_types::Layout;
use bald_output_compare::scratch::clear_gap;
use bald_reloc_records::Relocations;
use bald_reloc_scan::GF_DYNAMIC;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
/// riscv in-place label-difference arithmetic used in `.eh_frame` CFI.
#[derive(Clone, Copy)]
enum RvKind {
    Add,
    Sub,
    Set,
    Set6,
    Sub6,
    /// LoongArch's low-6-bit add (DW_CFA_advance_loc deltas).
    Add6,
}
/// The relocations that appear in `.eh_frame`, classified by effect so the
/// per-arch type numbers collapse to one apply path.
#[derive(Clone, Copy)]
enum EhReloc {
    Abs64,
    Pc64,
    Pc32,
    Unsigned32,
    Abs32S,
    /// An absolute 32-bit field read either way, signed or unsigned.
    Abs32,
    Wrap32,
    /// x86-64's `R_X86_64_16`: a udata2/sdata2 pointer, checked as either.
    Abs16,
    /// A 32-bit PC-relative field taken modulo 2^32, on the 32-bit targets
    /// whose GNU ld and lld relocation checks no range.
    PcWrap32,
    /// riscv read-modify-write of `w` bytes (Set6/Sub6 use the low 6 bits of 1).
    Rv(RvKind, usize),
}
impl EhReloc {
    /// An absolute address, which a PIC image would have to relocate.
    fn absolute(self) -> bool {
        matches!(
            self,
            EhReloc::Abs64
                | EhReloc::Unsigned32
                | EhReloc::Abs32S
                | EhReloc::Abs32
                | EhReloc::Wrap32
                | EhReloc::Abs16
        )
    }
    fn width(self) -> usize {
        match self {
            EhReloc::Abs64 | EhReloc::Pc64 => 8,
            EhReloc::Pc32
            | EhReloc::PcWrap32
            | EhReloc::Unsigned32
            | EhReloc::Abs32S
            | EhReloc::Abs32
            | EhReloc::Wrap32 => 4,
            EhReloc::Abs16 => 2,
            EhReloc::Rv(_, w) => w,
        }
    }
}
/// Refuse an absolute field naming local symbol `si` of a section, which
/// moves with a PIC image, as lld does.
#[cold]
#[inline(never)]
fn absolute_in_pic(arch: Arch, obj: &ObjectFile<'_>, rtype: u32, si: usize) -> Result<()> {
    let symbol = &obj.symbols[si];
    if symbol.is_abs() || symbol.is_undef() {
        return Ok(());
    }
    Err(bald_error::unsupported(format!(
        "{}: {} against `{}` cannot be used in a position-independent output; recompile \
         with -fPIC",
        obj.name,
        bald_elf_reloc_names::rtype_name(arch, rtype),
        obj.sym_display_name(si),
    )))
}

/// Map a target's `.eh_frame` relocation type to its effect. Returns `None` for
/// anything that should not appear there.
fn eh_reloc_kind(arch: Arch, rt: u32) -> Option<EhReloc> {
    Some(match arch {
        Arch::X86_64 => match rt {
            R_X86_64_64 => EhReloc::Abs64,
            R_X86_64_PC64 => EhReloc::Pc64,
            R_X86_64_PC32 | R_X86_64_PLT32 => EhReloc::Pc32,
            R_X86_64_32 => EhReloc::Unsigned32,
            R_X86_64_32S => EhReloc::Abs32S,
            R_X86_64_16 => EhReloc::Abs16,
            _ => return None,
        },
        // i386's .eh_frame is PC-relative 32-bit throughout, and an absolute
        // pointer where the CIE says so.
        Arch::X86 => match rt {
            R_386_32 => EhReloc::Wrap32,
            R_386_PC32 | R_386_PLT32 => EhReloc::PcWrap32,
            _ => return None,
        },
        // SH-4, as mold: DIR32 and REL32 (addends were read out of place).
        Arch::Sh4 | Arch::Sh4Be => match rt {
            bald_elf_sh4::R_SH_DIR32 => EhReloc::Wrap32,
            bald_elf_sh4::R_SH_REL32 => EhReloc::PcWrap32,
            _ => return None,
        },
        // m68k, as mold: PC32 throughout, R_68K_32 for an absolute pointer.
        Arch::M68k => match rt {
            bald_elf_m68k::R_68K_32 => EhReloc::Wrap32,
            bald_elf_m68k::R_68K_PC32 => EhReloc::PcWrap32,
            _ => return None,
        },
        Arch::Arm | Arch::ArmBe => match rt {
            bald_elf_types::R_ARM_ABS32 => EhReloc::Wrap32,
            bald_elf_arm::R_ARM_REL32 => EhReloc::PcWrap32,
            _ => return None,
        },
        Arch::Aarch64 | Arch::Aarch64Be => match rt {
            R_AARCH64_ABS64 => EhReloc::Abs64,
            R_AARCH64_PREL64 => EhReloc::Pc64,
            R_AARCH64_PREL32 => EhReloc::Pc32,
            // [-2^31, 2^32), as the section writer and lld check it.
            R_AARCH64_ABS32 => EhReloc::Abs32,
            _ => return None,
        },
        Arch::S390x => match rt {
            bald_elf_types::R_390_64 => EhReloc::Abs64,
            bald_elf_s390x::R_390_PC64 => EhReloc::Pc64,
            bald_elf_s390x::R_390_PC32 => EhReloc::Pc32,
            bald_elf_s390x::R_390_32 => EhReloc::Unsigned32,
            _ => return None,
        },
        // GCC's SPARC CFI is PC-relative 32-bit; the word forms come
        // aligned or not.
        Arch::Sparc64 => match bald_elf_sparc64::r_type(rt) {
            bald_elf_sparc64::R_SPARC_64 | bald_elf_sparc64::R_SPARC_UA64 => EhReloc::Abs64,
            bald_elf_sparc64::R_SPARC_DISP64 => EhReloc::Pc64,
            bald_elf_sparc64::R_SPARC_DISP32 => EhReloc::Pc32,
            bald_elf_sparc64::R_SPARC_32 | bald_elf_sparc64::R_SPARC_UA32 => EhReloc::Unsigned32,
            _ => return None,
        },
        Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => match rt {
            R_RISCV_64 if !arch.is_32bit() => EhReloc::Abs64,
            R_RISCV_32 => EhReloc::Wrap32,
            R_RISCV_32_PCREL => EhReloc::Pc32,
            R_RISCV_ADD8 => EhReloc::Rv(RvKind::Add, 1),
            R_RISCV_SUB8 => EhReloc::Rv(RvKind::Sub, 1),
            R_RISCV_SET8 => EhReloc::Rv(RvKind::Set, 1),
            R_RISCV_SET6 => EhReloc::Rv(RvKind::Set6, 1),
            R_RISCV_SUB6 => EhReloc::Rv(RvKind::Sub6, 1),
            R_RISCV_ADD16 => EhReloc::Rv(RvKind::Add, 2),
            R_RISCV_SUB16 => EhReloc::Rv(RvKind::Sub, 2),
            R_RISCV_SET16 => EhReloc::Rv(RvKind::Set, 2),
            R_RISCV_ADD32 => EhReloc::Rv(RvKind::Add, 4),
            R_RISCV_SUB32 => EhReloc::Rv(RvKind::Sub, 4),
            R_RISCV_SET32 => EhReloc::Rv(RvKind::Set, 4),
            R_RISCV_ADD64 => EhReloc::Rv(RvKind::Add, 8),
            R_RISCV_SUB64 => EhReloc::Rv(RvKind::Sub, 8),
            _ => return None,
        },
        // LoongArch's CFI label differences are ADD/SUB pairs like riscv's,
        // which relaxation keeps honest by moving the labels.
        Arch::LoongArch64 | Arch::LoongArch32 => {
            use bald_elf_loongarch::{
                R_LARCH_32, R_LARCH_32_PCREL, R_LARCH_64, R_LARCH_64_PCREL, R_LARCH_ADD6,
                R_LARCH_ADD8, R_LARCH_ADD16, R_LARCH_ADD32, R_LARCH_ADD64, R_LARCH_SUB6,
                R_LARCH_SUB8, R_LARCH_SUB16, R_LARCH_SUB32, R_LARCH_SUB64,
            };
            match rt {
                R_LARCH_64 => EhReloc::Abs64,
                R_LARCH_32 => EhReloc::Wrap32,
                R_LARCH_32_PCREL => EhReloc::Pc32,
                R_LARCH_64_PCREL => EhReloc::Pc64,
                R_LARCH_ADD6 => EhReloc::Rv(RvKind::Add6, 1),
                R_LARCH_SUB6 => EhReloc::Rv(RvKind::Sub6, 1),
                R_LARCH_ADD8 => EhReloc::Rv(RvKind::Add, 1),
                R_LARCH_SUB8 => EhReloc::Rv(RvKind::Sub, 1),
                R_LARCH_ADD16 => EhReloc::Rv(RvKind::Add, 2),
                R_LARCH_SUB16 => EhReloc::Rv(RvKind::Sub, 2),
                R_LARCH_ADD32 => EhReloc::Rv(RvKind::Add, 4),
                R_LARCH_SUB32 => EhReloc::Rv(RvKind::Sub, 4),
                R_LARCH_ADD64 => EhReloc::Rv(RvKind::Add, 8),
                R_LARCH_SUB64 => EhReloc::Rv(RvKind::Sub, 8),
                _ => return None,
            }
        }
        Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 => match rt {
            bald_elf_ppc64_abi::R_PPC64_ADDR64 => EhReloc::Abs64,
            bald_elf_ppc64::R_PPC64_REL64 => EhReloc::Pc64,
            bald_elf_ppc64::R_PPC64_REL32 => EhReloc::Pc32,
            bald_elf_ppc64::R_PPC64_ADDR32 => EhReloc::Unsigned32,
            _ => return None,
        },
        Arch::Ppc32 => match rt {
            bald_elf_ppc32::R_PPC_ADDR32 => EhReloc::Wrap32,
            bald_elf_ppc32::R_PPC_REL32 => EhReloc::PcWrap32,
            _ => return None,
        },
    })
}
#[derive(Clone, Copy)]
pub struct EhLayout<'a, 'link> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub eh: &'a EhFrames,
    pub deletions: &'a bald_layout_placement::Deletions,
    pub values: &'a [&'link [SymbolValue]],
    pub symbol_flags: &'a [&'link [u8]],
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    /// Which globals a shared library defines (`GF_DYNAMIC`), to tell an
    /// import the link gave no address from a symbol that is zero.
    pub global_flags: &'a [u8],
    pub resolution: &'a Resolution<'link>,
    pub got: &'a bald_got_types::GotTable,
    pub got_addr: u64,
    /// A PIE or a shared library.
    pub pic: bool,
}
impl<'a, 'link> EhLayout<'a, 'link> {
    pub fn new(layout: &'a Layout<'link>, resolution: &'a Resolution<'link>) -> Self {
        Self {
            deletions: &layout.relocations.deletions,
            arch: layout.target.arch,
            outsecs: &layout.sections.outsecs,
            eh_sec: layout.synthetic.eh_sec,
            eh_hdr_sec: layout.synthetic.eh_hdr_sec,
            eh: &layout.synthetic.eh,
            values: &layout.symbols.values,
            symbol_flags: &layout.symbols.symbol_flags,
            placements: &layout.sections.placements,
            merge: &layout.sections.merge,
            global_flags: &layout.relocations.global_flags,
            resolution,
            got: &layout.synthetic.got,
            got_addr: layout.synthetic.got_addr,
            pic: layout.image.pie || layout.dynamic.shared,
        }
    }
    /// Whether symbol `si` of `obj` is an import: its value is the
    /// canonical PLT entry or copy the relocation scan asked for, or
    /// nothing.
    #[cold]
    fn imported(&self, obj: &ObjectFile<'_>, file: usize, si: usize) -> bool {
        si.checked_sub(obj.first_global)
            .and_then(|index| self.resolution.file_globals[file].get(index))
            .is_some_and(|g| self.global_flags[g.index()] & GF_DYNAMIC != 0)
    }

    /// A section symbol's addend is an input offset. Resolve that coordinate
    /// before applying the relocation, just as the ordinary section writer
    /// does: neither fragment merging nor instruction deletion is linear.
    #[inline]
    fn section_target(
        &self,
        obj: &ObjectFile<'_>,
        file: bald_input_types::FileId,
        si: usize,
        value: u64,
        addend: i64,
    ) -> Result<(u64, i64)> {
        // Assigned values answer S+0 and every linear S+A without further input loads.
        if addend == 0 || (self.deletions.is_empty() && self.merge.is_empty()) {
            return Ok((value, addend));
        }
        let symbol = &obj.symbols[si];
        if symbol.sym_type() != bald_elf_types::STT_SECTION {
            return Ok((value, addend));
        }
        let Some(section) = obj.sym_real_section(si) else {
            return Ok((value, addend));
        };
        let placement = self.placements[file.index()][section.index()];
        if placement.out_sec == MERGE_SEC {
            let map = &self.merge[placement.merge_map().index()];
            let offset = symbol.st_value.wrapping_add_signed(addend);
            return Ok((map.map_addr(self.outsecs, offset)?, 0));
        }
        Ok((
            value,
            self.deletions.remap_addend(
                InputSectionId::new(file, section),
                symbol.st_value,
                addend,
                0,
            ),
        ))
    }
}
struct FragContext<'a, 'b, 'link> {
    files: &'a [FileRef<'link>],
    layout: &'a EhLayout<'b, 'link>,
    osec: &'a OutputSection,
    recording: bool,
}
struct WrittenRun {
    fdes: Vec<(u64, u64)>,
    slots: Vec<(usize, FdeOutputSlot)>,
}
/// A field out of its relocation's reach: a user-facing range error naming
/// where it is, as GNU ld's "relocation truncated to fit" does.
#[cold]
#[inline(never)]
fn range_error(arch: Arch, obj: &ObjectFile<'_>, rela: &Rela, si: usize) -> anyhow::Error {
    let target = format!("`{}`", obj.sym_display_name(si));
    bald_error::message(
        bald_error::ErrorKind::MalformedInput,
        format!(
            "{}:(.eh_frame+{:#x}): {} against {target} is out of range: the unwind \
             table cannot reach it from where the layout put it",
            obj.name,
            { rela.r_offset },
            bald_elf_reloc_names::rtype_name(arch, rela.rtype()),
        ),
    )
    .into_anyhow()
}

#[inline(always)]
fn put32<const BE: bool>(out: &mut [u8], at: usize, value: u32) {
    write32(out, at, if BE { value.swap_bytes() } else { value });
}
#[inline(always)]
fn put64<const BE: bool>(out: &mut [u8], at: usize, value: u64) {
    write64(out, at, if BE { value.swap_bytes() } else { value });
}

enum SectionRelocations<'a> {
    Borrowed(&'a Relocations<'a>),
    Sorted(Vec<Rela>),
}
impl SectionRelocations<'_> {
    fn view(&self) -> Relocations<'_> {
        match self {
            Self::Borrowed(rows) => **rows,
            Self::Sorted(rows) => Relocations::Full(rows),
        }
    }
}
/// Copy and relocate one ascending run of records. `run` begins at output
/// `.eh_frame` offset `base` and contains every byte of those records.
/// `BE`: the target is big-endian, and so is every field written here.
fn write_run<const BE: bool, const CLEAR_GAPS: bool, const REPLAY: bool>(
    context: &FragContext<'_, '_, '_>,
    frags: &[Frag],
    base: usize,
    run: &mut [u8],
) -> Result<WrittenRun> {
    let (write32, write64) = (put32::<BE>, put64::<BE>);
    let FragContext {
        files,
        layout,
        osec,
        recording,
    } = *context;
    let collect_fdes = REPLAY || layout.eh_hdr_sec.is_some();
    let capacity = frags.len().min(layout.eh.fde_count);
    let mut written = WrittenRun {
        fdes: Vec::with_capacity(if collect_fdes { capacity } else { 0 }),
        slots: if recording {
            Vec::with_capacity(capacity)
        } else {
            Vec::new()
        },
    };
    let mut previous_end = 0;
    // A section's records are consecutive: sort its relocations (rarely
    // needed) once for all of them.
    let mut section_relas: Option<(InputSectionId, SectionRelocations<'_>)> = None;
    let mut input_bytes = &[][..];
    let mut next_rela = 0;
    let mut previous_rela_end = None;
    let mut last_kind = (0, None);
    for frag in frags {
        if REPLAY && !matches!(frag.kind, FragKind::Fde { .. }) {
            continue;
        }
        let obj = &files[frag.section.file().index()];
        if section_relas
            .as_ref()
            .is_none_or(|(id, _)| *id != frag.section)
        {
            let shndx = frag.section.section().index();
            let relas = if layout.eh.unsorted.binary_search(&frag.section).is_ok() {
                SectionRelocations::Sorted(bald_eh_frame::sorted_relas(obj, shndx)?)
            } else {
                SectionRelocations::Borrowed(obj.relas_for(shndx)?)
            };
            input_bytes = obj.section_bytes(shndx)?;
            section_relas = Some((frag.section, relas));
            previous_rela_end = None;
        }
        let relas = section_relas
            .as_ref()
            .map_or_else(Relocations::default, |(_, relas)| relas.view());
        let bytes = &input_bytes[frag.in_off as usize..(frag.in_off + frag.len) as usize];
        let dst_off = if REPLAY {
            0
        } else {
            (frag.out_off as usize)
                .checked_sub(base)
                .ok_or_else(|| missing(".eh_frame record precedes its output run"))?
        };
        if CLEAR_GAPS && previous_end < dst_off {
            clear_gap(&mut run[previous_end..dst_off]);
        }
        let frag_addr = osec.addr + layout.eh.base + frag.out_off;
        run.get_mut(dst_off..dst_off + bytes.len())
            .ok_or_else(|| missing(".eh_frame record exceeds its output run"))?
            .copy_from_slice(bytes);
        let out = &mut *run;
        if let FragKind::Cie {
            relative_at: at @ 1..,
        } = frag.kind
        {
            out[dst_off + at as usize] = if obj.elf32 { 0x1b } else { 0x1c };
        }
        let values = &layout.values[frag.section.file().index()];
        let start = u64::from(frag.in_off);
        let end = start + u64::from(frag.len);
        if previous_rela_end != Some(start) {
            // A run can begin midway through a section, or skip discarded
            // FDEs. Search the suffix for forward gaps; a backward record or
            // new section starts over, preserving arbitrary record order.
            let from = if previous_rela_end.is_some_and(|previous| previous < start) {
                next_rela
            } else {
                0
            };
            next_rela = from + relas.slice(from..).partition_point(|r| r.r_offset < start);
        }
        let first_rela = next_rela;
        while next_rela < relas.len() && relas.at(next_rela).r_offset < end {
            next_rela += 1;
        }
        previous_rela_end = Some(end);
        let fragment_relas = relas.slice(first_rela..next_rela);
        for rela in fragment_relas {
            // A relocatable link neutralizes references from discarded
            // COMDAT copies with type zero, NONE on every supported ELF
            // architecture; skip it before classification and symbol indexing.
            let rtype = rela.rtype();
            if rtype == 0 {
                continue;
            }
            // Cache raw classification only: later GNU PIC conversion is fragment-specific.
            if last_kind.0 != rtype {
                last_kind = (rtype, eh_reloc_kind(layout.arch, rtype));
            }
            let Some(mut kind) = last_kind.1 else {
                return Err(bald_error::unsupported(format!(
                    "{}: unsupported relocation {} in .eh_frame",
                    obj.name,
                    bald_elf_reloc_names::rtype_name(layout.arch, rela.rtype())
                )));
            };
            // A relocation can still overrun the end of its record; reject
            // anything that would write out of bounds.
            let rel = match rela.r_offset.checked_sub(frag.in_off as u64) {
                Some(r) if (r as usize) + kind.width() <= bytes.len() => r as usize,
                _ => {
                    return Err(message(format!(
                        "{}: .eh_frame relocation offset out of range",
                        obj.name
                    )));
                }
            };
            let field = dst_off + rel;
            let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
            let s = values[si]
                .get(layout.symbol_flags[frag.section.file().index()][si])
                .ok_or_else(|| {
                    missing_message(format!(
                        "{}: undefined symbol in .eh_frame relocation",
                        obj.name
                    ))
                })?;
            // An import has an address in the image only if the scan asked
            // for one (a canonical PLT entry, a copy); without it the field
            // would point at zero.
            if s == 0 && layout.imported(obj, frag.section.file().index(), si) {
                if layout.arch.is_ppc64()
                    && matches!(kind, EhReloc::Abs64)
                    && let Some((encoding, pointer)) = bald_eh_personality::absolute(bytes)
                    && pointer == rel
                {
                    let global = layout.resolution.file_globals[frag.section.file().index()]
                        [si - obj.first_global];
                    let target = bald_got_types::GotTarget::Global(global);
                    let slot =
                        layout.got_addr + layout.got.address_offset(target, rela.r_addend)?;
                    // DW_EH_PE_indirect | pcrel | sdata8, preserving CIE size.
                    out[dst_off + encoding] = 0x9c;
                    write64(out, field, slot.wrapping_sub(frag_addr + rel as u64));
                    continue;
                }
                return Err(bald_error::internal(format!(
                    "internal error: {}: .eh_frame refers to `{}`, which a shared library \
                     defines, and the link gave it no address",
                    obj.name,
                    obj.sym_display_name(si)
                )));
            }
            let (s, a) = layout.section_target(obj, frag.section.file(), si, s, rela.r_addend)?;
            let p = frag_addr.wrapping_add(rel as u64);
            let relocation_error = || range_error(layout.arch, obj, &rela, si);
            let checked_signed32 = |value| signed32(value).ok_or_else(relocation_error);
            let checked_unsigned32 = |value| unsigned32(value).ok_or_else(relocation_error);
            let absolute = s.wrapping_add_signed(a);
            // The scan refused globals an absolute field cannot hold in a
            // PIC image, where nothing relocates .eh_frame; locals are left
            // to here, where every field is classified anyway.
            if kind.absolute() && layout.pic {
                let converted = rel == 8
                    && matches!(frag.kind, FragKind::Fde { cie, .. }
                    if matches!(layout.eh.frags[cie.index()].kind, FragKind::Cie { relative_at: 1.. }));
                if converted {
                    kind = if kind.width() == 8 {
                        EhReloc::Pc64
                    } else {
                        EhReloc::PcWrap32
                    };
                } else if si < obj.first_global {
                    absolute_in_pic(layout.arch, obj, rela.rtype(), si)?;
                }
            }
            match kind {
                EhReloc::Abs64 => write64(
                    out,
                    field,
                    s.checked_add_signed(a).ok_or_else(relocation_error)?,
                ),
                EhReloc::Pc64 => write64(out, field, absolute.wrapping_sub(p)),
                EhReloc::Pc32 => write32(
                    out,
                    field,
                    checked_signed32(absolute.wrapping_sub(p) as i64)?,
                ),
                EhReloc::PcWrap32 => write32(out, field, absolute.wrapping_sub(p) as u32),
                EhReloc::Unsigned32 => write32(
                    out,
                    field,
                    checked_unsigned32(s.checked_add_signed(a).ok_or_else(relocation_error)?)?,
                ),
                EhReloc::Abs32S => write32(out, field, checked_signed32(absolute as i64)?),
                EhReloc::Abs32 => write32(
                    out,
                    field,
                    signed32(absolute as i64)
                        .or_else(|| unsigned32(absolute))
                        .ok_or_else(relocation_error)?,
                ),
                // i386 and RISC-V specify their absolute 32-bit relocation
                // result modulo the field width.
                EhReloc::Wrap32 => write32(out, field, absolute as u32),
                EhReloc::Abs16 => {
                    let v = absolute as i64;
                    if !(-0x8000..0x1_0000).contains(&v) {
                        return Err(relocation_error());
                    }
                    bald_elf_byteorder::write(out, field, 2, BE, v as u64 & 0xffff);
                }
                // riscv in-place label-difference arithmetic (ADD/SUB/SET at a
                // byte width; SET6/SUB6 touch only the low 6 bits).
                EhReloc::Rv(kind, w) => {
                    let v = absolute;
                    let cur = bald_elf_byteorder::read(out, field, w, BE).unwrap_or(0);
                    let res = match kind {
                        RvKind::Add => cur.wrapping_add(v),
                        RvKind::Sub => cur.wrapping_sub(v),
                        RvKind::Set => v,
                        RvKind::Set6 => (cur & !0x3f) | (v & 0x3f),
                        RvKind::Sub6 => (cur & !0x3f) | (cur.wrapping_sub(v) & 0x3f),
                        RvKind::Add6 => (cur & !0x3f) | (cur.wrapping_add(v) & 0x3f),
                    };
                    bald_elf_byteorder::write(out, field, w, BE, res);
                }
            };
        }
        if let bald_layout_script_types::FragKind::Fde { cie, pc_enc } = frag.kind {
            // Rewrite the CIE pointer: distance from this field back to the
            // (possibly deduplicated, relocated) owning CIE.
            let cie_addr = osec.addr + layout.eh.base + layout.eh.frags[cie.index()].out_off;
            let delta = (frag_addr + 4)
                .checked_sub(cie_addr)
                .and_then(|delta| u32::try_from(delta).ok())
                .ok_or_else(|| missing("FDE CIE pointer exceeds its 32-bit field"))?;
            write32(out, dst_off + 4, delta);
            let (pc, covers_nothing) = bald_eh_frame::decode_pc_begin_in(
                &out[dst_off + 8..dst_off + bytes.len()],
                pc_enc,
                frag_addr + 8,
                layout.arch.word_size() as usize,
                BE,
            )
            .with_context(|| format!("{}: bad FDE", obj.name))?;
            let mut empty_fde = false;
            // x86 basic-block relaxation removes only a tail jump. Its FDE
            // range is a constant (unlike RISC-V label-difference relocations).
            if layout.arch == Arch::X86_64 && !layout.deletions.is_empty() {
                for rela in fragment_relas {
                    if rela.r_offset != u64::from(frag.in_off) + 8 {
                        continue;
                    }
                    let symbol = &obj.symbols[rela.sym() as usize];
                    let Some(section) = obj.sym_real_section(rela.sym() as usize) else {
                        continue;
                    };
                    let id = bald_input_types::InputSectionId::new(frag.section.file(), section);
                    if layout.deletions.section(id).is_none() {
                        continue;
                    }
                    let width = match pc_enc & 0x0f {
                        0 | 4 | 12 => 8,
                        3 | 11 => 4,
                        2 | 10 => 2,
                        _ => {
                            return Err(literal(
                                "unsupported FDE range encoding for basic-block relaxation",
                            ));
                        }
                    };
                    let start = symbol.st_value.wrapping_add_signed(rela.r_addend);
                    let range = out
                        .get_mut(dst_off + 8 + width..dst_off + 8 + 2 * width)
                        .ok_or_else(|| missing("truncated FDE range"))?;
                    let mut raw = [0u8; 8];
                    raw[..width].copy_from_slice(range);
                    let size = layout
                        .deletions
                        .remap_size(id, start, u64::from_le_bytes(raw));
                    range.copy_from_slice(&size.to_le_bytes()[..width]);
                    empty_fde = size == 0 && u64::from_le_bytes(raw) != 0;
                    break;
                }
            }
            // Omit deletion-empty programs; GNU also omits original empty ranges.
            if collect_fdes
                && !empty_fde
                && (!covers_nothing || layout.eh.input == bald_eh_frame_policy::Input::Lld)
            {
                written.fdes.push((pc, frag_addr));
            }
            if recording {
                written.slots.push((
                    frag.section.file().index(),
                    FdeOutputSlot::new(
                        frag.in_off,
                        (osec.offset + layout.eh.base + frag.out_off).get(),
                    ),
                ));
            }
        }
        if CLEAR_GAPS {
            previous_end = dst_off + bytes.len();
        }
    }
    if CLEAR_GAPS {
        clear_gap(&mut run[previous_end..]);
    }
    Ok(written)
}
/// Reuse the actual record relocator for address-dependent header planning.
/// The scratch allocation is bounded by the largest FDE, never the image.
#[cold]
pub fn fde_locations<'link>(
    files: &[FileRef<'link>],
    layout: EhLayout<'_, 'link>,
    mut visit: impl FnMut(u64, u64) -> Result<()>,
) -> Result<()> {
    let Some(section) = layout.eh_sec else {
        return Ok(());
    };
    let osec = &layout.outsecs[section];
    let context = FragContext {
        files,
        layout: &layout,
        osec,
        recording: false,
    };
    let largest = layout
        .eh
        .frags
        .iter()
        .filter(|frag| matches!(frag.kind, FragKind::Fde { .. }))
        .map(|frag| frag.len as usize)
        .max()
        .unwrap_or(0);
    let mut scratch = vec![0; largest];
    let written = if layout.arch.big_endian() {
        write_run::<true, false, true>(&context, &layout.eh.frags, 0, &mut scratch)?
    } else {
        write_run::<false, false, true>(&context, &layout.eh.frags, 0, &mut scratch)?
    };
    for (pc, record) in written.fdes {
        visit(pc, record)?;
    }
    if let Some(plan) = &layout.eh.generated {
        visit(
            layout.outsecs[plan.section].addr,
            osec.addr + layout.eh.base + plan.fde_offset(),
        )?;
    }
    Ok(())
}
pub fn write_eh_frame<'link>(
    cache_session: cache::CacheRecorder<'_>,
    preserve: bool,
    out: &mut [u8],
    files: &[FileRef<'link>],
    layout: EhLayout<'_, 'link>,
) -> Result<()> {
    let Some(eh_sec) = layout.eh_sec else {
        return Ok(());
    };
    let osec = &layout.outsecs[eh_sec];
    if layout.eh.base.saturating_add(layout.eh.size) > osec.size {
        return Err(message(format!(
            ".eh_frame plan requires {:#x} bytes at {:#x}, but its output section has {:#x}",
            layout.eh.size, layout.eh.base, osec.size
        )));
    }
    // The records' bytes only: a script can put input sections ahead of
    // them, which the content writer fills at the same time.
    let eh_start = usize::try_from(osec.offset + layout.eh.base)
        .map_err(|e| integer(e, ".eh_frame offset exceeds usize"))?;
    let eh_size =
        usize::try_from(layout.eh.size).map_err(|e| integer(e, ".eh_frame size exceeds usize"))?;
    let eh_end = eh_start
        .checked_add(eh_size)
        .ok_or_else(|| missing(".eh_frame output range overflows usize"))?;
    out.get(eh_start..eh_end)
        .ok_or_else(|| missing(".eh_frame output range exceeds the image"))?;
    (osec.addr + layout.eh.base)
        .checked_add(layout.eh.size)
        .ok_or_else(|| missing(".eh_frame address range overflows u64"))?;
    // Incremental recording retains each FDE's file slot for later body updates.
    let recording = cache::incremental_enabled(cache_session.read());
    let frags = &layout.eh.frags;
    let eh_out = &mut out[eh_start..eh_end];
    // Records normally occupy ascending, disjoint output ranges. That lets
    // fixed runs of records own disjoint slices of `.eh_frame`; anything
    // else keeps the single serial run over the whole section.
    // A fresh single-thread writer owns the whole zeroed section already.
    // Keep its relocation cursor and FDE allocation across fragment chunks.
    let partition = preserve || rayon::current_num_threads() > 1;
    let disjoint = partition
        && frags.windows(2).all(|pair| {
            pair[0]
                .out_off
                .checked_add(u64::from(pair[0].len))
                .is_some_and(|end| end <= pair[1].out_off)
        })
        && frags.last().is_none_or(|frag| {
            frag.out_off
                .checked_add(u64::from(frag.len))
                .is_some_and(|end| end <= layout.eh.size)
        });
    let compare_runs = preserve && disjoint;
    if preserve && !disjoint {
        // Irregular plans retain the original whole-region zero + serial writer.
        eh_out.fill(0);
    }
    const RUN: usize = 4096;
    let mut runs: Vec<(&[Frag], usize, &mut [u8])> = Vec::new();
    if disjoint && frags.len() > RUN {
        let mut rest = eh_out;
        let mut base = 0usize;
        for chunk in frags.chunks(RUN) {
            let first = chunk[0].out_off as usize;
            let end = chunk
                .last()
                .map(|frag| frag.out_off as usize + frag.len as usize)
                .unwrap_or(first);
            let (gap, tail) = std::mem::take(&mut rest).split_at_mut(first - base);
            if preserve {
                clear_gap(gap);
            }
            let (run, tail) = tail.split_at_mut(end - first);
            runs.push((chunk, first, run));
            rest = tail;
            base = end;
        }
        if preserve {
            clear_gap(rest);
        }
    } else {
        runs.push((frags, 0, eh_out));
    }
    let context = FragContext {
        files,
        layout: &layout,
        osec,
        recording,
    };
    let results = runs
        .into_par_iter()
        .map(|(chunk, base, run)| -> Result<WrittenRun> {
            let render = |bytes: &mut [u8]| match (layout.arch.big_endian(), compare_runs) {
                (true, true) => write_run::<true, true, false>(&context, chunk, base, bytes),
                (false, true) => write_run::<false, true, false>(&context, chunk, base, bytes),
                (true, false) => write_run::<true, false, false>(&context, chunk, base, bytes),
                (false, false) => write_run::<false, false, false>(&context, chunk, base, bytes),
            };
            if compare_runs
                && let Some(written) = bald_output_compare::scratch::materialize(run, render)?
            {
                return Ok(written);
            }
            render(run)
        })
        .collect::<Vec<_>>();
    let header = layout.eh_hdr_sec.is_some();
    let mut fde_table = Vec::with_capacity(if header { layout.eh.fde_count } else { 0 });
    let mut fde_slots: Vec<Vec<FdeOutputSlot>> = if recording {
        vec![Vec::new(); files.len()]
    } else {
        Vec::new()
    };
    for result in results {
        let written = result?;
        if header {
            fde_table.extend(written.fdes);
        }
        for (file, slot) in written.slots {
            fde_slots[file].push(slot);
        }
    }
    if recording {
        for (i, slots) in fde_slots.into_iter().enumerate() {
            if !slots.is_empty() {
                cache::record_fde_slots(cache_session, files[i].cache_record, slots);
            }
        }
    }
    bald_plt_unwind::write(out, layout.eh, osec, layout.outsecs, &mut fde_table)?;
    // Header v1: frame pointer, count, PC/FDE pairs; wide pointers use sdata8.
    let Some(hdr_sec) = layout.eh_hdr_sec else {
        return Ok(());
    };
    let hdr = &layout.outsecs[hdr_sec];
    let width = if layout.eh.wide_hdr { 8 } else { 4 };
    bald_bucket_sort::sort_by_position(&mut fde_table, |&(pc, _)| pc);
    if layout.eh.table == bald_eh_frame_policy::Table::Unique {
        fde_table.dedup_by_key(|entry| entry.0);
    }
    if matches!(
        layout.eh.table,
        bald_eh_frame_policy::Table::Omit | bald_eh_frame_policy::Table::Empty
    ) {
        let start = usize::try_from(hdr.offset)
            .map_err(|e| integer(e, ".eh_frame_hdr offset exceeds usize"))?;
        if layout.eh.table == bald_eh_frame_policy::Table::Empty {
            out[start + 4 + width..start + 8 + width].fill(0);
        }
        let bytes = &mut out[start..start + 4 + width];
        bytes[..4].copy_from_slice(&[1, if width == 8 { 0x1c } else { 0x1b }, 0xff, 0xff]);
        let pointer = (osec.addr + layout.eh.base).wrapping_sub(hdr.addr + 4);
        let pointer = if layout.arch.big_endian() {
            pointer.to_be_bytes()
        } else {
            pointer.to_le_bytes()
        };
        bytes[4..].copy_from_slice(if layout.arch.big_endian() {
            &pointer[8 - width..]
        } else {
            &pointer[..width]
        });
        return Ok(());
    }
    let header_size = fde_table
        .len()
        .checked_mul(2 * width)
        .and_then(|size| size.checked_add(8 + width))
        .ok_or_else(|| missing(".eh_frame_hdr size overflows usize"))?;
    let h = usize::try_from(hdr.offset)
        .map_err(|e| integer(e, ".eh_frame_hdr offset exceeds usize"))?;
    let header_end = h
        .checked_add(header_size)
        .ok_or_else(|| missing(".eh_frame_hdr output range overflows usize"))?;
    let header = out
        .get_mut(h..header_end)
        .ok_or_else(|| missing(".eh_frame_hdr output range exceeds the image"))?;
    header[0] = 1;
    header[2] = 0x03; // DW_EH_PE_udata4
    let eh_addr = osec.addr + layout.eh.base;
    let eh_pointer = eh_addr.wrapping_sub(hdr.addr.wrapping_add(4));
    let fde_count = u32::try_from(fde_table.len())
        .map_err(|e| integer(e, ".eh_frame_hdr contains more than u32::MAX FDEs"))?;
    let big = layout.arch.big_endian();
    if layout.eh.wide_hdr {
        header[1] = 0x1c; // DW_EH_PE_pcrel | sdata8
        header[3] = 0x3c; // DW_EH_PE_datarel | sdata8
        let put = |bytes: &mut [u8], at: usize, value: u64| {
            let value = if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            bytes[at..at + 8].copy_from_slice(&value);
        };
        put(header, 4, eh_pointer);
        let count = if big {
            fde_count.to_be_bytes()
        } else {
            fde_count.to_le_bytes()
        };
        header[12..16].copy_from_slice(&count);
        for (entry, (pc, fde)) in header[16..]
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(&fde_table)
        {
            put(entry, 0, pc.wrapping_sub(hdr.addr));
            put(entry, 8, fde.wrapping_sub(hdr.addr));
        }
        return Ok(());
    }
    header[1] = 0x1b; // DW_EH_PE_pcrel | sdata4
    header[3] = 0x3b; // DW_EH_PE_datarel | sdata4
    let eh_pointer = signed32(eh_pointer as i64).ok_or_else(|| {
        missing(".eh_frame pointer is out of .eh_frame_hdr's signed 32-bit range")
    })?;
    write32(header, 4, eh_pointer);
    write32(header, 8, fde_count);
    header[12..]
        .par_chunks_mut(8 * 4096)
        .zip(fde_table.par_chunks(4096))
        .try_for_each(|(entries, table)| -> Result<()> {
            for (i, (pc, fde)) in table.iter().enumerate() {
                let pc = signed32(pc.wrapping_sub(hdr.addr) as i64).ok_or_else(|| {
                    missing("FDE address is out of .eh_frame_hdr's signed 32-bit range")
                })?;
                let fde = signed32(fde.wrapping_sub(hdr.addr) as i64).ok_or_else(|| {
                    missing("FDE record is out of .eh_frame_hdr's signed 32-bit range")
                })?;
                write32(entries, i * 8, pc);
                write32(entries, 4 + i * 8, fde);
            }
            // Everything after the four encoding bytes is a 32-bit word.
            if big {
                bald_elf_byteorder::swap_words(entries, 4);
            }
            Ok(())
        })?;
    if big {
        bald_elf_byteorder::swap_words(&mut header[4..12], 4);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_modulo_width_architectures_use_wrapping_abs32() {
        assert!(matches!(
            eh_reloc_kind(Arch::X86, R_386_32),
            Some(EhReloc::Wrap32)
        ));
        assert!(matches!(
            eh_reloc_kind(Arch::Riscv64, R_RISCV_32),
            Some(EhReloc::Wrap32)
        ));
        assert!(matches!(
            eh_reloc_kind(Arch::X86_64, R_X86_64_32),
            Some(EhReloc::Unsigned32)
        ));
        // AAELF64 checks ABS32 as -2^31 <= X < 2^32.
        assert!(matches!(
            eh_reloc_kind(Arch::Aarch64, R_AARCH64_ABS32),
            Some(EhReloc::Abs32)
        ));
    }
}
