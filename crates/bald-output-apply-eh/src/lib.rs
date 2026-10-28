//! Rebuild and relocate ELF exception-frame sections.
use bald_eh_frame_types::{EhFrames, Frag};
use bald_error::implementation::{integer_context, literal, message, missing};

use anyhow::Result;
use bald_binary_write::{write_u32_le as write32, write_u64_le as write64};
use bald_elf_abi::Rela;
use bald_elf_types::Arch;
use bald_input_cache_state as cache;
use bald_input_cache_types::FdeOutputSlot;
use bald_input_types::{FileRef, InputSectionId, ObjectFile, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::{MERGE_SEC, Placement};

use bald_layout_types::Layout;
use bald_output_eh_reloc::{EhReloc, RvKind, kind as eh_reloc_kind};
use bald_reloc_records::Relocations;
use bald_reloc_scan::GF_DYNAMIC;
use bald_resolve_types::Resolution;
use rayon::prelude::*;

#[inline]
fn signed32(value: i64) -> Option<u32> {
    i32::try_from(value).ok().map(|value| value as u32)
}

#[inline]
fn unsigned32(value: u64) -> Option<u32> {
    u32::try_from(value).ok()
}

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
    fn short_pc(
        &self,
        obj: &ObjectFile<'_>,
        frag: &Frag,
        relas: &Relocations<'_>,
    ) -> Result<Option<u64>> {
        let Some(rela) = relas.iter().find(|rela| {
            rela.r_offset == u64::from(frag.in_off) + 8
                && rela.rtype() == bald_elf_types::R_X86_64_PC16
        }) else {
            return Ok(None);
        };
        let si = rela.sym() as usize;
        let value = self.values[frag.section.file().index()][si]
            .get(self.symbol_flags[frag.section.file().index()][si])
            .ok_or_else(|| missing("undefined symbol in .eh_frame PC16 relocation"))?;
        let (symbol, addend) =
            self.section_target(obj, frag.section.file(), si, value, rela.r_addend)?;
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
        // The assigned value already answers S+0. This is the usual FDE
        // label reference, and needs no further symbol or placement loads.
        if addend == 0 {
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

// Probe each input table once, outside the chunk/render writer. Typed slice
// reductions let the ordinary all-false case vectorize without decoding rows.
#[inline(never)]
fn has_extensions(files: &[FileRef<'_>], placements: &[&mut [Placement]]) -> bool {
    let extended = |kind: u32| {
        matches!(
            kind,
            bald_elf_types::R_X86_64_GOTPCREL | bald_elf_types::R_X86_64_PC16
        )
    };
    placements.iter().enumerate().any(|(file, placements)| {
        placements.iter().enumerate().any(|(section, placement)| {
            if placement.out_sec != bald_layout_placement::EH_FRAME_SEC {
                return false;
            }
            let Ok(relas) = files[file].relas_for(section) else {
                return true;
            };
            match *relas {
                Relocations::Full(rows) => rows
                    .iter()
                    .fold(false, |found, row| found | extended(row.rtype())),
                Relocations::Compact(rows) => rows
                    .iter()
                    .fold(false, |found, row| found | extended(row.decode().rtype())),
            }
        })
    })
}

/// Copy and relocate one ascending run of records. `run` begins at output
/// `.eh_frame` offset `base` and contains every byte of those records.
/// `BE`: the target is big-endian, and so is every field written here.
#[inline(never)]
fn write_run<const BE: bool, const CLEAR_GAPS: bool, const EXTENDED: bool>(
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
    // Each fragment emits at most one FDE/slot. Fresh runs have the same
    // bound as rewritten runs; reserve only the optional slots we record.
    let capacity = frags.len().min(layout.eh.fde_count);
    let mut written = WrittenRun {
        fdes: Vec::with_capacity(capacity),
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
    let mut next_rela = 0;
    let mut previous_rela_end = None;
    for frag in frags {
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
            section_relas = Some((frag.section, relas));
            previous_rela_end = None;
        }
        let relas = section_relas
            .as_ref()
            .map_or_else(Relocations::default, |(_, relas)| relas.view());
        let original = bald_eh_frame::frag_bytes(files, frag)?;
        let rewrite = if EXTENDED {
            layout
                .eh
                .rewrites
                .as_deref()
                .and_then(|p| p.record(frag.out_off))
        } else {
            None
        };
        let bytes = rewrite.map_or(original, |r| r.bytes.as_slice());
        let dst_off = (frag.out_off as usize)
            .checked_sub(base)
            .ok_or_else(|| missing(".eh_frame record precedes its output run"))?;
        if CLEAR_GAPS && previous_end < dst_off {
            clear_gap(&mut run[previous_end..dst_off]);
        }
        let frag_addr = osec.addr + layout.eh.base + frag.out_off;
        run.get_mut(dst_off..dst_off + bytes.len())
            .ok_or_else(|| missing(".eh_frame record exceeds its output run"))?
            .copy_from_slice(bytes);
        let out = &mut *run;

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
            if rela.rtype() == 0 {
                continue;
            }
            // .eh_frame carries the same handful of pointer relocations on every
            // target, but with per-arch type numbers (and the same number means
            // different things across arches), so classify by (arch, type).
            let Some(mut kind) = eh_reloc_kind::<EXTENDED>(layout.arch, rela.rtype(), layout.lld)
            else {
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
                    return Err(message(format!(
                        "{}: .eh_frame relocation offset out of range",
                        obj.name
                    )));
                }
            };
            let converted = rewrite.is_some_and(|record| record.relative(rel)) && kind.absolute();
            let converted_unsigned = converted && rewrite.is_some_and(|record| !record.signed);
            if converted {
                kind = match kind.width() {
                    8 => EhReloc::Pc64,
                    4 if layout.arch.is_32bit() => EhReloc::PcWrap32,
                    4 => EhReloc::Pc32,
                    _ => EhReloc::Pc16,
                };
            }
            let rel = rewrite.map_or(rel, |record| record.offset(rel));
            let field = dst_off + rel;
            let si = bald_input_types::SymbolId::from_u32(rela.sym()).index();
            if EXTENDED && matches!(kind, EhReloc::GotPc32) {
                let p = frag_addr.wrapping_add(rel as u64);
                let symbol = bald_input_types::InputSymbolId::new(
                    frag.section.file(),
                    bald_input_types::SymbolId::from_usize_unchecked(si),
                );
                let target = bald_reloc::got_target(obj, layout.resolution, symbol)?;
                let slot = layout.got_addr.wrapping_add(
                    layout
                        .got
                        .offset_of(bald_got_types::GotEntry::Addr(target))?,
                );
                let value = slot.wrapping_add_signed(rela.r_addend).wrapping_sub(p) as i64;
                write32(
                    out,
                    field,
                    signed32(value).ok_or_else(|| {
                        bald_eh_frame_policy::range_error(layout.arch, obj, &rela, si)
                    })?,
                );
                continue;
            }
            let s = values[si]
                .get(layout.symbol_flags[frag.section.file().index()][si])
                .ok_or_else(|| {
                    bald_error::implementation::missing_message(format!(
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
            let relocation_error =
                || bald_eh_frame_policy::range_error(layout.arch, obj, &rela, si);
            let checked_signed32 = |value| signed32(value).ok_or_else(relocation_error);
            let checked_unsigned32 = |value| unsigned32(value).ok_or_else(relocation_error);
            let absolute = s.wrapping_add_signed(a);
            // The scan refused globals an absolute field cannot hold in a
            // PIC image, where nothing relocates .eh_frame; locals are left
            // to here, where every field is classified anyway.
            if kind.absolute() && layout.pic && si < obj.first_global {
                bald_eh_frame_policy::absolute_in_pic(layout.arch, obj, rela.rtype(), si)?;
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
                    if converted_unsigned {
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
                    let (minimum, maximum) = if converted_unsigned {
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

        if let Some(record) = rewrite {
            for &input in &record.fields {
                if fragment_relas
                    .iter()
                    .any(|r| r.r_offset == u64::from(frag.in_off) + input as u64 && r.rtype() != 0)
                {
                    continue;
                }
                let field = record.offset(input);
                let source = &bytes[field..field + record.width];
                let mut raw = [0u8; 8];
                if BE {
                    raw[8 - record.width..].copy_from_slice(source);
                } else {
                    raw[..record.width].copy_from_slice(source);
                }
                let value = if BE {
                    u64::from_be_bytes(raw)
                } else {
                    u64::from_le_bytes(raw)
                };
                if value == 0 && input != 8 {
                    continue;
                }
                let value = value.wrapping_sub(frag_addr + field as u64);
                let raw = if BE {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                };
                out[dst_off + field..dst_off + field + record.width].copy_from_slice(if BE {
                    &raw[8 - record.width..]
                } else {
                    &raw[..record.width]
                });
            }
        }
        if let bald_eh_frame_types::FragKind::Fde { cie, pc_enc } = frag.kind {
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
            .map_err(|error| {
                bald_error::implementation::context_message(error, format!("{}: bad FDE", obj.name))
            })?;
            // LLD indexes the relocated symbol even when an unsigned short field wraps.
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
                    empty_fde = size == 0;
                    break;
                }
            }
            // A function split into basic-block sections can leave an FDE
            // that covers nothing; like lld, it gets no search-table entry
            // (two entries for one address would make the lookup ambiguous).
            if !empty_fde && !covers_nothing {
                written.fdes.push((pc, frag_addr));
            }

            if recording && rewrite.is_none() {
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

/// Render only the EH payload for a suspect header plan. No cache records,
/// diagnostics, output transaction, or image-sized scratch mapping are used.
#[cold]
pub fn header_ranges<'link>(
    files: &[FileRef<'link>],
    layout: EhLayout<'_, 'link>,
) -> Result<Vec<(u64, u64, u64)>> {
    let Some(section) = layout.eh_sec else {
        return Ok(Vec::new());
    };
    let osec = &layout.outsecs[section];
    let mut bytes =
        vec![
            0;
            usize::try_from(layout.eh.size)
                .map_err(|error| integer_context(error, ".eh_frame scratch exceeds usize"))?
        ];
    let context = FragContext {
        files,
        layout: &layout,
        osec,
        recording: false,
    };
    let result = if layout.arch.big_endian() {
        write_run::<true, false, true>(&context, &layout.eh.frags, 0, &mut bytes)?
    } else {
        write_run::<false, false, true>(&context, &layout.eh.frags, 0, &mut bytes)?
    };
    let base = osec.addr + layout.eh.base;
    let mut ranges = result
        .fdes
        .into_iter()
        .map(|(pc, fde)| {
            let offset = fde - base;
            let index = layout
                .eh
                .frags
                .partition_point(|frag| frag.out_off < offset);
            let frag = layout
                .eh
                .frags
                .get(index)
                .ok_or_else(|| missing("header FDE has no fragment"))?;
            let bald_eh_frame_types::FragKind::Fde { pc_enc, .. } = frag.kind else {
                return Err(literal("header entry names a CIE"));
            };
            let record = bytes
                .get(offset as usize..offset as usize + layout.eh.output_len(frag) as usize)
                .ok_or_else(|| missing("header FDE exceeds EH payload"))?;
            let range = bald_eh_frame_policy::header::range(
                record,
                pc_enc,
                layout.arch.word_size() as usize,
                layout.arch.big_endian(),
            )
            .ok_or_else(|| missing("eh_frame: truncated or unsupported FDE range"))?;
            Ok((pc, fde, range))
        })
        .collect::<Result<Vec<_>>>()?;
    if let Some(plan) = layout.eh.plt_unwind.as_deref() {
        ranges.extend(plan.ranges(base, layout.outsecs));
    }
    Ok(ranges)
}

fn clear_gap(bytes: &mut [u8]) {
    if bytes.iter().any(|&byte| byte != 0) {
        bytes.fill(0);
    }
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
    // Only record bytes: the content writer fills any script prefix concurrently.
    let eh_start = usize::try_from(osec.offset + layout.eh.base)
        .map_err(|error| integer_context(error, ".eh_frame offset exceeds usize"))?;
    let eh_size = usize::try_from(layout.eh.size)
        .map_err(|error| integer_context(error, ".eh_frame size exceeds usize"))?;
    let eh_end = eh_start
        .checked_add(eh_size)
        .ok_or_else(|| missing(".eh_frame output range overflows usize"))?;
    out.get(eh_start..eh_end)
        .ok_or_else(|| missing(".eh_frame output range exceeds the image"))?;
    (osec.addr + layout.eh.base)
        .checked_add(layout.eh.size)
        .ok_or_else(|| missing(".eh_frame address range overflows u64"))?;
    // Record each output FDE location so retained links can copy edited
    // pc_range and CFI bodies in place.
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
                .checked_add(layout.eh.output_len(&pair[0]))
                .is_some_and(|end| end <= pair[1].out_off)
        })
        && frags.last().is_none_or(|frag| {
            frag.out_off
                .checked_add(layout.eh.output_len(frag))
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
                .map(|frag| frag.out_off as usize + layout.eh.output_len(frag) as usize)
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
    // Converted absolute fields can become short PC-relative extensions too.
    let extended = layout.eh.rewrites.is_some()
        || layout.arch == Arch::X86_64 && has_extensions(files, layout.placements);
    let context = FragContext {
        files,
        layout: &layout,
        osec,
        recording,
    };
    let results = runs
        .into_par_iter()
        .map(|(chunk, base, run)| -> Result<WrittenRun> {
            let render = |bytes: &mut [u8]| match (layout.arch.big_endian(), compare_runs, extended)
            {
                (true, true, false) => write_run::<true, true, false>(&context, chunk, base, bytes),
                (false, true, false) => {
                    write_run::<false, true, false>(&context, chunk, base, bytes)
                }
                (true, false, false) => {
                    write_run::<true, false, false>(&context, chunk, base, bytes)
                }
                (false, false, false) => {
                    write_run::<false, false, false>(&context, chunk, base, bytes)
                }
                (true, true, true) => write_run::<true, true, true>(&context, chunk, base, bytes),
                (false, true, true) => write_run::<false, true, true>(&context, chunk, base, bytes),
                (true, false, true) => write_run::<true, false, true>(&context, chunk, base, bytes),
                (false, false, true) => {
                    write_run::<false, false, true>(&context, chunk, base, bytes)
                }
            };
            if compare_runs
                && let Some(written) = bald_output_compare::scratch::materialize(run, render)?
            {
                return Ok(written);
            }
            render(run)
        })
        .collect::<Vec<_>>();
    let mut fde_table: Vec<(u64, u64)> = Vec::with_capacity(layout.eh.fde_count);
    let mut fde_slots: Vec<Vec<FdeOutputSlot>> = if recording {
        vec![Vec::new(); files.len()]
    } else {
        Vec::new()
    };
    for result in results {
        let written = result?;
        fde_table.extend(written.fdes);
        for (file, slot) in written.slots {
            fde_slots[file].push(slot);
        }
    }

    if let Some(plan) = layout.eh.plt_unwind.as_deref() {
        let base = osec.addr + layout.eh.base;
        plan.write(&mut out[eh_start..eh_end], base, layout.outsecs)?;
        fde_table.extend(
            plan.ranges(base, layout.outsecs)
                .map(|(pc, fde, _)| (pc, fde)),
        );
    }
    if recording {
        for (i, slots) in fde_slots.into_iter().enumerate() {
            if !slots.is_empty() {
                cache::record_fde_slots(cache_session, files[i].cache_record, slots);
            }
        }
    }

    // .eh_frame_hdr: version 1; eh_frame_ptr as pcrel sdata4; fde_count as
    // udata4; table entries as datarel (hdr-relative) sdata4 pairs. A wide
    // table makes both pointers sdata8, as lld does when one needs it.
    //
    // There may be no header section: --no-eh-frame-hdr suppresses it while
    // .eh_frame stays.
    let Some(hdr_sec) = layout.eh_hdr_sec else {
        return Ok(());
    };
    if layout.eh.omit_hdr {
        return bald_eh_frame_policy::header::write_omitted(
            out,
            &layout.outsecs[hdr_sec],
            osec.addr + layout.eh.base,
            layout.eh.wide_hdr,
            layout.arch.big_endian(),
        );
    }
    bald_bucket_sort::sort_by_position(&mut fde_table, |&(pc, _)| pc);
    if let Some(expected) = layout.eh.header_count {
        fde_table.dedup_by_key(|entry| entry.0);
        if fde_table.len() != expected {
            return Err(literal(
                "settled .eh_frame_hdr entry count changed during output",
            ));
        }
    }
    let hdr = &layout.outsecs[hdr_sec];
    let width = if layout.eh.wide_hdr { 8 } else { 4 };
    let header_size = fde_table
        .len()
        .checked_mul(2 * width)
        .and_then(|size| size.checked_add(8 + width))
        .ok_or_else(|| missing(".eh_frame_hdr size overflows usize"))?;
    let h = usize::try_from(hdr.offset)
        .map_err(|error| integer_context(error, ".eh_frame_hdr offset exceeds usize"))?;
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
    let fde_count = u32::try_from(fde_table.len()).map_err(|error| {
        integer_context(error, ".eh_frame_hdr contains more than u32::MAX FDEs")
    })?;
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
    fn fixed_width_encoders_reject_truncation() {
        assert_eq!(unsigned32(u64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(unsigned32(u64::from(u32::MAX) + 1), None);

        assert_eq!(signed32(i64::from(i32::MIN)), Some(i32::MIN as u32));
        assert_eq!(signed32(i64::from(i32::MAX)), Some(i32::MAX as u32));
        assert_eq!(signed32(i64::from(i32::MAX) + 1), None);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod gap_tests {
    #[test]
    fn zero_holes_remain_clean_and_corrupted_holes_are_repaired() {
        use std::io::Write;
        use std::time::{Duration, UNIX_EPOCH};
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&[0; 8193]).unwrap();
        file.sync_all().unwrap();
        // SAFETY: the exclusively owned backing file stays mapped and is never resized.
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        let old = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        file.set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        super::clear_gap(&mut map);
        assert_eq!(file.metadata().unwrap().modified().unwrap(), old);
        map[4095..4098].fill(0xa5);
        super::clear_gap(&mut map[4096..4098]);
        assert_eq!(&map[4095..4099], &[0xa5, 0, 0, 0]);
    }
}
