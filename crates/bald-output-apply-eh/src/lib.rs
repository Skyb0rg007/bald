//! Rebuild and relocate ELF exception-frame sections.

use anyhow::Result;
use bald_binary_write::{signed32, unsigned32, write_u32_le as write32, write_u64_le as write64};
use bald_eh_frame_policy::errors::{absolute_in_pic, range_error};
use bald_elf_abi::Rela;
use bald_elf_types::Arch;
use bald_error::implementation::anyhow_context_message as context_error;
use bald_error::implementation::{integer_context as integer, literal, message, missing, missing_message};
use bald_input_cache_state as cache;
use bald_input_cache_types::FdeOutputSlot;
use bald_input_types::{FileRef, InputSectionId, ObjectFile, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::{MERGE_SEC, Placement};
use bald_layout_script_types::{EhFrames, Frag, FragKind};
use bald_layout_types::Layout;
use bald_output_compare::scratch::clear_gap;
use bald_output_eh_reloc::{EhReloc, RvKind, kind as eh_reloc_kind};
use bald_reloc_records::Relocations;
use bald_reloc_scan::GF_DYNAMIC;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
#[derive(Clone, Copy)]
pub struct EhLayout<'a, 'link> {
    pub arch: Arch,
    pub lld: bool,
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
            lld: layout.target.lld,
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

    #[cold]
    fn short_pc(&self, obj: &ObjectFile<'_>, frag: &Frag, relas: &Relocations<'_>) -> Result<Option<u64>> {
        let Some(rela) = relas
            .iter()
            .find(|rela| rela.r_offset == u64::from(frag.in_off) + 8 && rela.rtype() == bald_elf_types::R_X86_64_PC16)
        else {
            return Ok(None);
        };
        let si = rela.sym() as usize;
        let value = self.values[frag.section.file().index()][si]
            .get(self.symbol_flags[frag.section.file().index()][si])
            .ok_or_else(|| missing("undefined symbol in .eh_frame PC16 relocation"))?;
        let (symbol, addend) = self.section_target(obj, frag.section.file(), si, value, rela.r_addend)?;
        Ok(Some(symbol.wrapping_add_signed(addend)))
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
        Ok((value, self.deletions.remap_addend(InputSectionId::new(file, section), symbol.st_value, addend, 0)))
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
    // Only the cold GNU header-validation replay needs complete ranges.
    ranges: Vec<u64>,
    slots: Vec<(usize, FdeOutputSlot)>,
}
// Keep the ordinary writer's loop and live state unchanged. Only a real
// extension transfers its completed prefix into this cold suffix dispatcher.
#[cold]
#[inline(never)]
fn write_extended_suffix<const BE: bool, const CLEAR_GAPS: bool, const REPLAY: bool>(
    context: &FragContext<'_, '_, '_>,
    frags: &[Frag],
    current: &Frag,
    dst_off: usize,
    run: &mut [u8],
    mut written: WrittenRun,
) -> Result<WrittenRun> {
    // `current` is an element of `frags`; integer addresses avoid retaining
    // an extra induction counter in the ordinary per-record loop.
    let first = (std::ptr::from_ref(current).addr() - frags.as_ptr().addr()) / std::mem::size_of::<Frag>();
    let mut tail = write_run::<BE, CLEAR_GAPS, REPLAY, true>(
        context,
        &frags[first..],
        current.out_off as usize,
        &mut run[dst_off..],
    )?;
    if written.fdes.is_empty() && written.slots.is_empty() {
        return Ok(tail);
    }
    written.fdes.append(&mut tail.fdes);
    written.ranges.append(&mut tail.ranges);
    written.slots.append(&mut tail.slots);
    Ok(written)
}
#[inline(always)]
fn put32<const BE: bool>(out: &mut [u8], at: usize, value: u32) {
    write32(out, at, if BE { value.swap_bytes() } else { value });
}
#[inline(always)]
fn put64<const BE: bool>(out: &mut [u8], at: usize, value: u64) {
    write64(out, at, if BE { value.swap_bytes() } else { value });
}

#[inline]
fn write_mapped<const BE: bool, const CLEAR: bool>(
    context: &FragContext<'_, '_, '_>,
    frags: &[Frag],
    base: usize,
    run: &mut [u8],
) -> Result<WrittenRun> {
    if context.layout.eh.header_proof.as_ref().is_some_and(|p| p.rewrites.is_some()) {
        write_run::<BE, CLEAR, false, true>(context, frags, base, run)
    } else {
        write_run::<BE, CLEAR, false, false>(context, frags, base, run)
    }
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
#[inline(never)]
fn write_run<const BE: bool, const CLEAR_GAPS: bool, const REPLAY: bool, const EXTENDED: bool>(
    context: &FragContext<'_, '_, '_>,
    frags: &[Frag],
    base: usize,
    run: &mut [u8],
) -> Result<WrittenRun> {
    let (write32, write64) = (put32::<BE>, put64::<BE>);
    let FragContext { files, layout, osec, recording } = *context;
    let collect_fdes = REPLAY || layout.eh_hdr_sec.is_some();
    let capacity = frags.len().min(layout.eh.fde_count);
    let mut written = WrittenRun {
        fdes: Vec::with_capacity(if collect_fdes { capacity } else { 0 }),
        ranges: if REPLAY && !layout.lld { Vec::with_capacity(capacity) } else { Vec::new() },
        slots: if recording { Vec::with_capacity(capacity) } else { Vec::new() },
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
        if section_relas.as_ref().is_none_or(|(id, _)| *id != frag.section) {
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
        let relas = section_relas.as_ref().map_or_else(Relocations::default, |(_, relas)| relas.view());
        let original = &input_bytes[frag.in_off as usize..(frag.in_off + frag.len) as usize];
        let rewrite = if EXTENDED { layout.eh.rewrite_record(frag.out_off) } else { None };
        let bytes = rewrite.map_or(original, |r| r.bytes.as_slice());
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
        if let FragKind::Cie { relative_at: at @ 1.. } = frag.kind {
            out[dst_off + at as usize] = if obj.elf32 { 0x1b } else { 0x1c };
        }
        let values = &layout.values[frag.section.file().index()];
        let start = u64::from(frag.in_off);
        let end = start + u64::from(frag.len);
        if previous_rela_end != Some(start) {
            // A run can begin midway through a section, or skip discarded
            // FDEs. Search the suffix for forward gaps; a backward record or
            // new section starts over, preserving arbitrary record order.
            let from = if previous_rela_end.is_some_and(|previous| previous < start) { next_rela } else { 0 };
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
                last_kind = (rtype, eh_reloc_kind::<EXTENDED>(layout.arch, rtype, layout.lld));
            }
            let Some(mut kind) = last_kind.1 else {
                // Dispatch only the current record and its suffix. Earlier
                // records and their table rows are already final; the current
                // record is recopied from immutable input before relocation.
                if !EXTENDED
                    && layout.arch == Arch::X86_64
                    && (rtype == bald_elf_types::R_X86_64_PC16
                        || rtype == bald_elf_types::R_X86_64_GOTPCREL && !layout.lld)
                {
                    return write_extended_suffix::<BE, CLEAR_GAPS, REPLAY>(
                        context, frags, frag, dst_off, run, written,
                    );
                }
                return Err(bald_error::unsupported(format!(
                    "{}: unsupported relocation {} in .eh_frame",
                    obj.name,
                    bald_elf_reloc_names::rtype_name(layout.arch, rela.rtype())
                )));
            };
            // A relocation can still overrun the end of its record; reject
            // anything that would write out of bounds.
            let rel = match rela.r_offset.checked_sub(frag.in_off as u64) {
                Some(r) if (r as usize) + kind.width() <= original.len() => r as usize,
                _ => {
                    return Err(message(format!("{}: .eh_frame relocation offset out of range", obj.name)));
                }
            };
            let converted = rewrite.is_some_and(|r| r.relative(rel))
                && kind.absolute()
                && kind.width() == layout.arch.word_size() as usize;
            let unsigned = converted && rewrite.is_some_and(|r| !r.signed);
            if converted {
                kind = match kind.width() {
                    8 => EhReloc::Pc64,
                    4 if layout.arch.is_32bit() => EhReloc::PcWrap32,
                    4 => EhReloc::Pc32,
                    _ => EhReloc::Pc16,
                };
            }
            let rel = rewrite.map_or(rel, |r| r.offset(rel));
            let field = dst_off + rel;
            let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
            if EXTENDED && matches!(kind, EhReloc::GotPc32) {
                let p = frag_addr.wrapping_add(rel as u64);
                let symbol = bald_input_types::InputSymbolId::new(
                    frag.section.file(),
                    bald_input_types::SymbolId::from_usize_unchecked(si),
                );
                let target = bald_reloc::got_target(obj, layout.resolution, symbol)?;
                let slot = layout.got_addr.wrapping_add(layout.got.offset_of(bald_got_types::GotEntry::Addr(target))?);
                let value = slot.wrapping_add_signed(rela.r_addend).wrapping_sub(p) as i64;
                write32(out, field, signed32(value).ok_or_else(|| range_error(layout.arch, obj, &rela, si))?);
                continue;
            }
            let s = values[si]
                .get(layout.symbol_flags[frag.section.file().index()][si])
                .ok_or_else(|| missing_message(format!("{}: undefined symbol in .eh_frame relocation", obj.name)))?;
            if !converted
                && !layout.lld
                && layout.pic
                && bald_eh_frame_policy::absolute_cfi(obj.e_machine, rela.rtype())
                && !(layout.arch.is_ppc64() && s == 0 && layout.imported(obj, frag.section.file().index(), si))
            {
                let (value, addend) = layout.section_target(obj, frag.section.file(), si, s, rela.r_addend)?;
                let value = value.wrapping_add_signed(addend);
                if kind.width() == 8 {
                    write64(out, field, value);
                } else {
                    write32(out, field, value as u32);
                }
                continue;
            }
            // An import has an address in the image only if the scan asked
            // for one (a canonical PLT entry, a copy); without it the field
            // would point at zero.
            if s == 0 && layout.imported(obj, frag.section.file().index(), si) {
                if layout.arch.is_ppc64()
                    && matches!(kind, EhReloc::Abs64)
                    && let Some((encoding, pointer)) = bald_eh_personality::absolute(bytes)
                    && pointer == rel
                {
                    let global = layout.resolution.file_globals[frag.section.file().index()][si - obj.first_global];
                    let target = bald_got_types::GotTarget::Global(global);
                    let slot = layout.got_addr + layout.got.address_offset(target, rela.r_addend)?;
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
                    kind = if kind.width() == 8 { EhReloc::Pc64 } else { EhReloc::PcWrap32 };
                } else if si < obj.first_global || !layout.lld {
                    absolute_in_pic(layout.arch, obj, rela.rtype(), si)?;
                }
            }
            match kind {
                EhReloc::Abs64 => write64(out, field, s.checked_add_signed(a).ok_or_else(relocation_error)?),
                EhReloc::Pc64 => write64(out, field, absolute.wrapping_sub(p)),
                EhReloc::Pc32 => write32(
                    out,
                    field,
                    if unsigned {
                        checked_unsigned32(absolute.wrapping_sub(p))?
                    } else {
                        checked_signed32(absolute.wrapping_sub(p) as i64)?
                    },
                ),
                EhReloc::Pc16 => {
                    if !EXTENDED {
                        return Err(literal("internal .eh_frame extension dispatch mismatch"));
                    }
                    let value = absolute.wrapping_sub(p) as i64;
                    let (minimum, maximum) = if unsigned {
                        (0, 0x1_0000)
                    } else if layout.lld || converted {
                        (-0x8000, 0x8000)
                    } else {
                        (-0x1_0000, 0x1_0000)
                    };
                    if !(minimum..maximum).contains(&value) {
                        return Err(relocation_error());
                    }
                    bald_elf_byteorder::write(out, field, 2, BE, value as u64 & 0xffff);
                }
                EhReloc::GotPc32 => unreachable!("GOT fields are applied before symbol values"),
                EhReloc::PcWrap32 => write32(out, field, absolute.wrapping_sub(p) as u32),
                EhReloc::Unsigned32 => {
                    write32(out, field, checked_unsigned32(s.checked_add_signed(a).ok_or_else(relocation_error)?)?)
                }
                EhReloc::Abs32S => write32(out, field, checked_signed32(absolute as i64)?),
                EhReloc::Abs32 => write32(
                    out,
                    field,
                    signed32(absolute as i64).or_else(|| unsigned32(absolute)).ok_or_else(relocation_error)?,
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
        if let Some(record) = rewrite {
            for &input in &record.fields {
                if fragment_relas.iter().any(|r| r.r_offset == u64::from(frag.in_off) + input as u64 && r.rtype() != 0)
                {
                    continue;
                }
                let field = record.offset(input);
                let value = bald_elf_byteorder::read(out, dst_off + field, record.width, BE)
                    .ok_or_else(|| missing("converted EH pointer exceeds its record"))?;
                if value != 0 || input == 8 {
                    bald_elf_byteorder::write(
                        out,
                        dst_off + field,
                        record.width,
                        BE,
                        value.wrapping_sub(frag_addr + field as u64),
                    );
                }
            }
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

            let (mut pc, covers_nothing) = bald_eh_frame::decode_pc_begin_in(
                &out[dst_off + 8..dst_off + bytes.len()],
                pc_enc,
                frag_addr + 8,
                layout.arch.word_size() as usize,
                BE,
            )
            .map_err(|e| context_error(e, format!("{}: bad FDE", obj.name)))?;
            // LLD indexes the relocated symbol, even if an unsigned two-byte
            // field wraps a negative displacement; GNU indexes decoded bytes.
            if EXTENDED && pc_enc == 0x12 && layout.lld && layout.arch == Arch::X86_64 {
                pc = layout.short_pc(obj, frag, &fragment_relas)?.unwrap_or(pc);
            }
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
                            return Err(literal("unsupported FDE range encoding for basic-block relaxation"));
                        }
                    };
                    let start = symbol.st_value.wrapping_add_signed(rela.r_addend);
                    let range = out
                        .get_mut(dst_off + 8 + width..dst_off + 8 + 2 * width)
                        .ok_or_else(|| missing("truncated FDE range"))?;
                    let mut raw = [0u8; 8];
                    raw[..width].copy_from_slice(range);
                    let size = layout.deletions.remap_size(id, start, u64::from_le_bytes(raw));
                    range.copy_from_slice(&size.to_le_bytes()[..width]);
                    empty_fde = size == 0 && u64::from_le_bytes(raw) != 0;
                    break;
                }
            }
            // Omit deletion-empty programs; GNU also omits original empty ranges.
            if collect_fdes && !empty_fde && (!covers_nothing || layout.eh.input == bald_eh_frame_policy::Input::Lld) {
                written.fdes.push((pc, frag_addr));
                if REPLAY && !layout.lld {
                    let width = match pc_enc & 15 {
                        0 | 8 => layout.arch.word_size() as usize,
                        2 | 10 => 2,
                        3 | 11 => 4,
                        _ => 8,
                    };
                    written.ranges.push(
                        bald_elf_byteorder::read(out, dst_off + 8 + width, width, BE)
                            .ok_or_else(|| missing("truncated FDE range"))?,
                    );
                }
            }
            if recording && rewrite.is_none() {
                written.slots.push((
                    frag.section.file().index(),
                    FdeOutputSlot::new(frag.in_off, (osec.offset + layout.eh.base + frag.out_off).get()),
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
    fde_ranges(files, layout, |pc, record, _| visit(pc, record))
}
/// The same relocated replay, retaining GNU ranges for overlap validation.
#[cold]
pub fn fde_ranges<'link>(
    files: &[FileRef<'link>],
    layout: EhLayout<'_, 'link>,
    mut visit: impl FnMut(u64, u64, u64) -> Result<()>,
) -> Result<()> {
    let Some(section) = layout.eh_sec else {
        return Ok(());
    };
    let osec = &layout.outsecs[section];
    let context = FragContext { files, layout: &layout, osec, recording: false };
    // Replay renders each FDE alone in scratch, so runs of records are
    // independent; their results concatenate in record order.
    const RUN: usize = 4096;
    let runs: Vec<&[Frag]> = if rayon::current_num_threads() > 1 && layout.eh.frags.len() > RUN {
        layout.eh.frags.chunks(RUN).collect()
    } else {
        vec![&layout.eh.frags[..]]
    };
    let written = runs
        .into_par_iter()
        .map(|frags| -> Result<WrittenRun> {
            let largest = (frags.iter())
                .filter(|frag| matches!(frag.kind, FragKind::Fde { .. }))
                .map(|frag| layout.eh.output_len(frag) as usize)
                .max()
                .unwrap_or(0);
            let mut scratch = vec![0; largest];
            if layout.arch.big_endian() {
                write_run::<true, false, true, true>(&context, frags, 0, &mut scratch)
            } else {
                write_run::<false, false, true, true>(&context, frags, 0, &mut scratch)
            }
        })
        .collect::<Result<Vec<_>>>()?;
    for run in written {
        for (index, (pc, record)) in run.fdes.into_iter().enumerate() {
            visit(pc, record, run.ranges.get(index).copied().unwrap_or(0))?;
        }
    }
    let mut current = layout.eh.generated.as_deref();
    while let Some(plan) = current {
        visit(
            layout.outsecs[plan.section].addr.wrapping_add(plan.code_offset),
            osec.addr + layout.eh.base + plan.fde_offset(),
            plan.span,
        )?;
        current = plan.next.as_deref();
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
    if osec.is_nobits() {
        return Ok(());
    }
    if layout.eh.base.saturating_add(layout.eh.size) > osec.size {
        return Err(message(format!(
            ".eh_frame plan requires {:#x} bytes at {:#x}, but its output section has {:#x}",
            layout.eh.size, layout.eh.base, osec.size
        )));
    }
    // The records' bytes only: a script can put input sections ahead of
    // them, which the content writer fills at the same time.
    let eh_start =
        usize::try_from(osec.offset + layout.eh.base).map_err(|e| integer(e, ".eh_frame offset exceeds usize"))?;
    let eh_size = usize::try_from(layout.eh.size).map_err(|e| integer(e, ".eh_frame size exceeds usize"))?;
    let eh_end = eh_start.checked_add(eh_size).ok_or_else(|| missing(".eh_frame output range overflows usize"))?;
    out.get(eh_start..eh_end).ok_or_else(|| missing(".eh_frame output range exceeds the image"))?;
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
            pair[0].out_off.checked_add(layout.eh.output_len(&pair[0])).is_some_and(|end| end <= pair[1].out_off)
        })
        && frags.last().is_none_or(|frag| {
            frag.out_off.checked_add(layout.eh.output_len(frag)).is_some_and(|end| end <= layout.eh.size)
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
            let end =
                chunk.last().map(|frag| frag.out_off as usize + layout.eh.output_len(frag) as usize).unwrap_or(first);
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
    let context = FragContext { files, layout: &layout, osec, recording };
    let results = runs
        .into_par_iter()
        .map(|(chunk, base, run)| -> Result<WrittenRun> {
            let render = |bytes: &mut [u8]| match (layout.arch.big_endian(), compare_runs) {
                (true, true) => write_mapped::<true, true>(&context, chunk, base, bytes),
                (false, true) => write_mapped::<false, true>(&context, chunk, base, bytes),
                (true, false) => write_mapped::<true, false>(&context, chunk, base, bytes),
                (false, false) => write_mapped::<false, false>(&context, chunk, base, bytes),
            };
            if compare_runs && let Some(written) = bald_output_compare::scratch::materialize(run, render)? {
                return Ok(written);
            }
            render(run)
        })
        .collect::<Vec<_>>();
    let header = layout.eh_hdr_sec.is_some();
    let mut fde_table = Vec::with_capacity(if header { layout.eh.fde_count } else { 0 });
    let mut fde_slots: Vec<Vec<FdeOutputSlot>> = if recording { vec![Vec::new(); files.len()] } else { Vec::new() };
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
    if hdr.is_nobits() {
        return Ok(());
    }
    let width = if layout.eh.wide_hdr { 8 } else { 4 };
    bald_bucket_sort::sort_by_position(&mut fde_table, |&(pc, _)| pc);
    if layout.eh.table == bald_eh_frame_policy::Table::Unique {
        fde_table.dedup_by_key(|entry| entry.0);
    }
    if matches!(layout.eh.table, bald_eh_frame_policy::Table::Omit | bald_eh_frame_policy::Table::Empty) {
        let start = usize::try_from(hdr.offset).map_err(|e| integer(e, ".eh_frame_hdr offset exceeds usize"))?;
        if layout.eh.table == bald_eh_frame_policy::Table::Empty {
            out[start + 4 + width..start + 8 + width].fill(0);
        }
        let bytes = &mut out[start..start + 4 + width];
        bytes[..4].copy_from_slice(&[1, if width == 8 { 0x1c } else { 0x1b }, 0xff, 0xff]);
        let pointer = (osec.addr + layout.eh.base).wrapping_sub(hdr.addr + 4);
        let pointer = if layout.arch.big_endian() { pointer.to_be_bytes() } else { pointer.to_le_bytes() };
        bytes[4..].copy_from_slice(if layout.arch.big_endian() { &pointer[8 - width..] } else { &pointer[..width] });
        return Ok(());
    }
    let h = usize::try_from(hdr.offset).map_err(|e| integer(e, ".eh_frame_hdr offset exceeds usize"))?;
    let header_end = clear_header_tail(out, h, fde_table.len(), layout.eh.fde_count, width)?;
    let header = out.get_mut(h..header_end).ok_or_else(|| missing(".eh_frame_hdr output range exceeds the image"))?;
    header[0] = 1;
    header[2] = 0x03; // DW_EH_PE_udata4
    let eh_addr = osec.addr + layout.eh.base;
    let eh_pointer = eh_addr.wrapping_sub(hdr.addr.wrapping_add(4));
    let fde_count =
        u32::try_from(fde_table.len()).map_err(|e| integer(e, ".eh_frame_hdr contains more than u32::MAX FDEs"))?;
    let big = layout.arch.big_endian();
    if layout.eh.wide_hdr {
        header[1] = 0x1c; // DW_EH_PE_pcrel | sdata8
        header[3] = 0x3c; // DW_EH_PE_datarel | sdata8
        let put = |bytes: &mut [u8], at: usize, value: u64| {
            let value = if big { value.to_be_bytes() } else { value.to_le_bytes() };
            bytes[at..at + 8].copy_from_slice(&value);
        };
        put(header, 4, eh_pointer);
        let count = if big { fde_count.to_be_bytes() } else { fde_count.to_le_bytes() };
        header[12..16].copy_from_slice(&count);
        for (entry, (pc, fde)) in header[16..].as_chunks_mut::<16>().0.iter_mut().zip(&fde_table) {
            put(entry, 0, pc.wrapping_sub(hdr.addr));
            put(entry, 8, fde.wrapping_sub(hdr.addr));
        }
        return Ok(());
    }
    header[1] = 0x1b; // DW_EH_PE_pcrel | sdata4
    header[3] = 0x3b; // DW_EH_PE_datarel | sdata4
    let modulo32 = !layout.lld && layout.arch.is_32bit();
    let eh_pointer = if modulo32 { header_offset32::<true>(eh_pointer) } else { header_offset32::<false>(eh_pointer) }
        .ok_or_else(|| missing(".eh_frame pointer is out of .eh_frame_hdr's signed 32-bit range"))?;
    write32(header, 4, eh_pointer);
    write32(header, 8, fde_count);
    if modulo32 {
        write_header_entries::<true>(&mut header[12..], &fde_table, hdr.addr, big)?;
    } else {
        write_header_entries::<false>(&mut header[12..], &fde_table, hdr.addr, big)?;
    }
    if big {
        bald_elf_byteorder::swap_words(&mut header[4..12], 4);
    }
    Ok(())
}

#[inline]
fn header_offset32<const MODULO32: bool>(offset: u64) -> Option<u32> {
    if MODULO32 { Some(offset as u32) } else { signed32(offset as i64) }
}
// Select wrapping once per table; ordinary 64-bit entries keep the same
// signed-range checks without a target-policy branch inside their loop.
fn write_header_entries<const MODULO32: bool>(
    entries: &mut [u8],
    fde_table: &[(u64, u64)],
    header_addr: u64,
    big: bool,
) -> Result<()> {
    entries.par_chunks_mut(8 * 4096).zip(fde_table.par_chunks(4096)).try_for_each(|(entries, table)| -> Result<()> {
        for (i, (pc, fde)) in table.iter().enumerate() {
            let pc = header_offset32::<MODULO32>(pc.wrapping_sub(header_addr))
                .ok_or_else(|| missing("FDE address is out of .eh_frame_hdr's signed 32-bit range"))?;
            let fde = header_offset32::<MODULO32>(fde.wrapping_sub(header_addr))
                .ok_or_else(|| missing("FDE record is out of .eh_frame_hdr's signed 32-bit range"))?;
            write32(entries, i * 8, pc);
            write32(entries, 4 + i * 8, fde);
        }
        // Everything after the four encoding bytes is a 32-bit word.
        if big {
            bald_elf_byteorder::swap_words(entries, 4);
        }
        Ok(())
    })
}

// Only unused synthetic rows belong to this writer. Input sections and
// script data can occupy the rest of the output .eh_frame_hdr section.
fn clear_header_tail(out: &mut [u8], start: usize, rows: usize, reserved: usize, width: usize) -> Result<usize> {
    let end = start
        .checked_add(eh_header_size(rows, width)?)
        .ok_or_else(|| missing(".eh_frame_hdr output range overflows usize"))?;
    let reserved_end = start
        .checked_add(eh_header_size(reserved, width)?)
        .ok_or_else(|| missing(".eh_frame_hdr output range overflows usize"))?;
    out.get_mut(end..reserved_end)
        .ok_or_else(|| missing(".eh_frame_hdr reserved rows exceed the image or plan"))?
        .fill(0);
    Ok(end)
}

fn eh_header_size(rows: usize, width: usize) -> Result<usize> {
    rows.checked_mul(2 * width)
        .and_then(|size| size.checked_add(8 + width))
        .ok_or_else(|| missing(".eh_frame_hdr size overflows usize"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_types::{R_386_32, R_AARCH64_ABS32, R_RISCV_32, R_X86_64_32};
    #[test]
    fn gnu_elf32_header_offsets_wrap_at_the_target_address_width() {
        let offset = 0xfff0_0000u64.wrapping_sub(0x0804_9000);
        assert_eq!(header_offset32::<true>(offset), Some(0xf7eb_7000));
        assert_eq!(header_offset32::<false>(offset), None);
        let reverse = 0x10000u64.wrapping_sub(0xfff0_0000);
        assert_eq!(header_offset32::<true>(reverse), Some(0x0011_0000));
        assert_eq!(header_offset32::<false>(reverse), None);
        assert_eq!(header_offset32::<false>((-16i64) as u64), Some(0xffff_fff0));
    }
    #[test]
    fn unused_header_rows_clear_without_touching_input_payload() {
        for width in [4, 8] {
            let start = 16;
            let written = 8 + width + 2 * width;
            let reserved = 8 + width + 3 * 2 * width;
            let mut output = vec![0x5a; start + reserved + 64];
            let end = clear_header_tail(&mut output, start, 1, 3, width).unwrap();
            assert_eq!(end, start + written);
            assert!(output[..end].iter().all(|&byte| byte == 0x5a));
            assert!(output[end..start + reserved].iter().all(|&byte| byte == 0));
            assert!(output[start + reserved..].iter().all(|&byte| byte == 0x5a));
        }
    }

    #[test]
    fn invalid_header_reservations_leave_the_output_untouched() {
        let mut output = [0x5a; 64];
        assert!(clear_header_tail(&mut output, 0, 3, 1, 4).is_err());
        assert!(clear_header_tail(&mut output, usize::MAX, 0, 0, 4).is_err());
        assert!(clear_header_tail(&mut output, 0, 0, usize::MAX, 8).is_err());
        assert_eq!(output, [0x5a; 64]);
    }

    #[test]
    fn only_modulo_width_architectures_use_wrapping_abs32() {
        assert!(matches!(eh_reloc_kind::<false>(Arch::X86, R_386_32, false), Some(EhReloc::Wrap32)));
        assert!(matches!(eh_reloc_kind::<false>(Arch::Riscv64, R_RISCV_32, false), Some(EhReloc::Wrap32)));
        assert!(matches!(eh_reloc_kind::<false>(Arch::X86_64, R_X86_64_32, false), Some(EhReloc::Unsigned32)));
        // AAELF64 checks ABS32 as -2^31 <= X < 2^32.
        assert!(matches!(eh_reloc_kind::<false>(Arch::Aarch64, R_AARCH64_ABS32, false), Some(EhReloc::Abs32)));
    }

    #[test]
    fn fixed_width_encoders_reject_truncation() {
        assert_eq!(unsigned32(u64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(unsigned32(u64::from(u32::MAX) + 1), None);

        assert_eq!(signed32(i64::from(i32::MIN)), Some(i32::MIN as u32));
        assert_eq!(signed32(i64::from(i32::MAX)), Some(i32::MAX as u32));
        assert_eq!(signed32(i64::from(i32::MAX) + 1), None);
    }
}
