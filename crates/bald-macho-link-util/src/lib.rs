use anyhow::{Result, bail};
use bald_binary_read::FixedRecord;
use bald_error::InternalErrorExt as _;
use bald_macho_chain_encoding::Auth;
use bald_macho_core::{Def, MachoPlacements, OutSec, SegOut};
use bald_macho_dyld::{Bind, Rebase, WeakBind};
use bald_macho_ids::{AtomId, DylibOrdinal, InputSymbolId, ObjectId, OutputSegmentId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_loh::import_ord;
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_types::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED,
    CPU_TYPE_X86_64, RelocationInfo, S_THREAD_LOCAL_VARIABLES, X86_64_RELOC_SUBTRACTOR,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

#[inline(always)]
fn relocation_field(bytes: &[u8], offset: usize) -> Result<FixedRecord<'_, 8>> {
    FixedRecord::at(bytes, offset)
        .internal_context("Mach-O relocation field escaped its validated section bounds")
}

/// The data segment holding `address`, and that segment's base.
fn data_segment(
    data_segments: &[SegOut],
    text_segment_index: OutputSegmentId,
    address: u64,
) -> Option<(OutputSegmentId, u64)> {
    let (k, segment) = (data_segments.iter().enumerate())
        .find(|(_, sg)| address >= sg.vmaddr && address < sg.vmaddr + sg.vmsize)?;
    Some((
        OutputSegmentId::from_usize_unchecked(text_segment_index.index() + 1 + k),
        segment.vmaddr,
    ))
}

/// Where placed section `si` of object `oi` lands, when dyld fixes up
/// pointers in it at all. Zero-fill holds none. Debug data is not slid at
/// runtime: a debugger applies the slide itself, and ld64 emits no fixups
/// for it. Fixing it up would also corrupt chained fixups, whose `next`
/// counts 4-byte strides that DWARF's unaligned address fields cannot meet.
#[inline]
fn fixup_section_addr(
    out_sections: &[OutSec],
    placements: &MachoPlacements,
    oi: usize,
    si: usize,
) -> Option<u64> {
    let pl = placements.get(AtomId::from_indices_unchecked(oi, si))?;
    let out = &out_sections[pl.out_sec.index()];
    if out.zerofill || matches!(out.segname.as_str(), "__DWARF" | "__LLVM") {
        return None;
    }
    Some(out.addr + pl.offset)
}

/// `*_RELOC_SUBTRACTOR` for the object's architecture.
fn subtractor_type(obj: &MachoObject<'_>) -> u8 {
    if obj.cputype == CPU_TYPE_X86_64 {
        X86_64_RELOC_SUBTRACTOR
    } else {
        ARM64_RELOC_SUBTRACTOR
    }
}

/// An 8-byte data pointer. An authenticated pointer is one too; what differs
/// is that dyld signs it.
#[inline]
fn is_data_pointer(r: &RelocationInfo) -> bool {
    matches!(
        r.r_type(),
        ARM64_RELOC_UNSIGNED | ARM64_RELOC_AUTHENTICATED_POINTER
    ) && r.field_width() == 8
}

/// An authenticated pointer's signing scheme and addend, lifted from the
/// INPUT's field: relocation has already replaced the output slot with the
/// resolved address.
#[inline]
fn auth_and_addend(
    obj: &MachoObject<'_>,
    sec: &MachoSection,
    r: &RelocationInfo,
) -> Result<Option<(Auth, i64)>> {
    if r.r_type() != ARM64_RELOC_AUTHENTICATED_POINTER {
        return Ok(None);
    }
    let field = relocation_field(obj.section_bytes(sec), r.r_address as usize)?.u64_le::<0>();
    Ok(Some(bald_macho_chain_encoding::decode_auth(field)))
}

/// Inputs used to find in-image pointers that dyld must slide.
pub struct RebaseInputs<'a> {
    pub out_sections: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    /// Resolved definitions: a pointer to an absolute one is not slid.
    pub globals: &'a FxHashMap<NameId, Def>,
    pub object_names: &'a ObjectNames,
    pub imports: &'a FxHashMap<NameId, DylibOrdinal>,
    pub text_segment_index: OutputSegmentId,
    pub data_segments: &'a [SegOut],
    pub image_base: u64,
    pub text_vmsize: u64,
    /// Weak definitions of this image that dyld coalesces: their pointers
    /// need weak binds, plus rebases when encoded as classic fixups.
    pub weak_defs: &'a FxHashSet<NameId>,
    /// `-no_pie`: the image loads where it was linked, so a pointer into it
    /// needs no rebase, wherever it is; binds and weak binds still apply.
    pub no_pie: bool,
}

/// The in-image pointers dyld fixes up at load time.
pub struct DataPointers {
    pub rebases: Vec<Rebase>,
    pub weak_binds: Vec<WeakBind>,
}

pub fn collect_rebases(input: &RebaseInputs<'_>) -> Result<DataPointers> {
    let &RebaseInputs {
        out_sections,
        placements,
        objects,
        globals,
        object_names,
        imports,
        text_segment_index,
        data_segments,
        image_base,
        text_vmsize,
        weak_defs,
        no_pie,
    } = input;
    let data_vmaddr = image_base + text_vmsize;
    // Each object's entries depend on it alone; keep object order.
    let per_object: Vec<DataPointers> =
        (objects
            .par_iter()
            .enumerate()
            .map(|(oi, obj)| -> Result<DataPointers> {
                let mut rebases = Vec::new();
                let mut weak_binds = Vec::new();
                let object_id = ObjectId::from_usize_unchecked(oi);
                for (si, sec) in obj.sections.iter().enumerate() {
                    if !owns_fixups(sec, out_sections, placements, oi, si) {
                        continue;
                    }
                    // A thread-local descriptor holds { thunk, key, offset }: the thunk
                    // is BOUND (to __tlv_bootstrap) and the offset is rewritten to a
                    // region-relative value after relocation — neither is a pointer
                    // dyld should slide, so nothing in this section is rebased.
                    if sec.sect_type() == S_THREAD_LOCAL_VARIABLES {
                        continue;
                    }
                    let Some(out_addr) = fixup_section_addr(out_sections, placements, oi, si)
                    else {
                        continue;
                    };
                    let subtractor = subtractor_type(obj);
                    let mut minuend = false;
                    for r in &sec.relocs {
                        // The UNSIGNED half of a SUBTRACTOR pair stores a
                        // difference, which no slide changes.
                        if std::mem::replace(&mut minuend, r.r_type() == subtractor) {
                            continue;
                        }
                        let narrow = r.r_type() == ARM64_RELOC_UNSIGNED
                            && !r.pcrel()
                            && r.field_width() == 4;
                        if !is_data_pointer(r) && !narrow {
                            continue;
                        }
                        let signing = auth_and_addend(obj, sec, r)?;
                        let auth = signing.map(|(auth, _)| auth);
                        let mut weak_name = None;
                        let mut bound = false;
                        if r.is_extern() {
                            let symbol_id = SymbolId::from_raw(r.symbolnum());
                            let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                            // An absolute value does not move with the image.
                            let symbol = &obj.symbols[symbol_id.index()];
                            if symbol.is_absolute()
                                || ((!symbol.is_defined_sect()
                                    || (symbol.is_weak_def() && symbol.is_ext()))
                                    && matches!(globals.get(&name), Some(Def::Absolute { .. })))
                            {
                                continue;
                            }
                            bound = import_ord(obj, *r, name, imports).is_some();
                            if weak_defs.contains(&name) {
                                weak_name = Some(obj.sym_name(&obj.symbols[symbol_id.index()]));
                            }
                        }
                        if no_pie && !bound && weak_name.is_none() {
                            continue; // written in place, never slid
                        }
                        let field_addr = out_addr + r.r_address as u64;
                        // dyld fixes up 8-byte pointers in writable segments
                        // only. ld64 rejects anything else, as text or 32-bit
                        // relocations.
                        let fixup = if bound { "bind" } else { "rebase" };
                        if narrow {
                            bail!(
                                "{}: 32-bit pointer at {field_addr:#x} in {},{} needs a {fixup}, \
                                 which dyld cannot apply to 4 bytes",
                                obj.name,
                                sec.segname,
                                sec.sectname
                            );
                        }
                        if field_addr < data_vmaddr {
                            bail!(
                                "{}: pointer at {field_addr:#x} in read-only {},{} needs a \
                                 {fixup} (a text relocation)",
                                obj.name,
                                sec.segname,
                                sec.sectname
                            );
                        }
                        if bound {
                            continue; // bound, not rebased
                        }
                        let Some((seg, seg_base)) =
                            data_segment(data_segments, text_segment_index, field_addr)
                        else {
                            continue;
                        };
                        if let Some(name) = weak_name {
                            // Record the input addend; the relocated field
                            // holds the linked definition plus that addend.
                            let off = r.r_address as usize;
                            weak_binds.push(WeakBind {
                                seg,
                                seg_off: field_addr - seg_base,
                                name: name.to_vec(),
                                addend: match signing {
                                    Some((_, addend)) => addend,
                                    None => {
                                        relocation_field(obj.section_bytes(sec), off)?.i64_le::<0>()
                                    }
                                },
                                auth,
                            });
                            continue;
                        }
                        rebases.push(Rebase {
                            seg,
                            seg_off: field_addr - seg_base,
                            auth,
                        });
                    }
                }
                Ok(DataPointers {
                    rebases,
                    weak_binds,
                })
            }))
        .collect::<Result<_>>()?;
    let mut pointers = DataPointers {
        rebases: Vec::new(),
        weak_binds: Vec::new(),
    };
    for object in per_object {
        pointers.rebases.extend(object.rebases);
        pointers.weak_binds.extend(object.weak_binds);
    }
    Ok(pointers)
}

pub struct DirectBindInputs<'a> {
    pub out_sections: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
    pub names: &'a NameTable<'a>,
    pub imports: &'a FxHashMap<NameId, DylibOrdinal>,
    pub text_segment_index: OutputSegmentId,
    pub data_segments: &'a [SegOut],
    pub weak_imports: &'a FxHashSet<NameId>,
}

/// A direct dyld bind together with the interned identity of its symbol.
/// Keeping the ID beside the byte-level bind avoids recovering identity from
/// the serialized name in the finish phase.
pub struct NamedBind {
    pub name: NameId,
    pub bind: Bind,
}

/// Direct 64-bit pointer imports (an UNSIGNED reloc to a dylib symbol), which
/// dyld binds in place: one bind per such location.
pub fn collect_direct_binds(input: &DirectBindInputs<'_>) -> Result<Vec<NamedBind>> {
    let &DirectBindInputs {
        out_sections: out_secs,
        placements,
        objects,
        object_names,
        names,
        imports,
        text_segment_index: text_seg_idx,
        data_segments: data_segs,
        weak_imports: weak,
    } = input;
    // Each object's entries depend on it alone; keep object order.
    let per_object: Vec<Vec<_>> =
        (objects
            .par_iter()
            .enumerate()
            .map(|(oi, obj)| -> Result<Vec<_>> {
                let mut binds = Vec::new();
                let object_id = ObjectId::from_usize_unchecked(oi);
                for (si, sec) in obj.sections.iter().enumerate() {
                    if !owns_fixups(sec, out_secs, placements, oi, si) {
                        continue;
                    }
                    // Debug data is never fixed up at load time, though its
                    // accelerator tables reach undefined symbols.
                    let Some(out_addr) = fixup_section_addr(out_secs, placements, oi, si) else {
                        continue;
                    };
                    for r in &sec.relocs {
                        if !is_data_pointer(r) || !r.is_extern() {
                            continue;
                        }
                        let auth_and_addend = auth_and_addend(obj, sec, r)?;
                        let symbol_id = SymbolId::from_raw(r.symbolnum());
                        let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                        let Some(ord) = import_ord(obj, *r, name, imports) else {
                            continue;
                        };
                        // An UNSIGNED relocation's addend is IMPLICIT, in the field,
                        // which dyld overwrites wholesale, so the bind must carry it
                        // (e.g. a typeinfo's `vtable + 16`).
                        let addend = match auth_and_addend {
                            Some((_, addend)) => addend,
                            None => {
                                let bytes = obj.section_bytes(sec);
                                let off = r.r_address as usize;
                                relocation_field(bytes, off)?.i64_le::<0>()
                            }
                        };
                        let field_addr = out_addr + r.r_address as u64;
                        let Some((seg, seg_base)) =
                            data_segment(data_segs, text_seg_idx, field_addr)
                        else {
                            continue;
                        };
                        binds.push(NamedBind {
                            name,
                            bind: Bind {
                                seg,
                                seg_off: field_addr - seg_base,
                                dylib_ordinal: ord,
                                // ObjectNames canonicalizes N_INDR and -alias
                                // imports; the input nlist still has the alias.
                                name: names[name].to_vec(),
                                addend,
                                weak: weak.contains(&name),
                                auth: auth_and_addend.map(|(auth, _)| auth),
                            },
                        });
                    }
                }
                Ok(binds)
            }))
        .collect::<Result<_>>()?;
    Ok(per_object.into_iter().flatten().collect())
}

// Folded constant descriptors share output bytes; only the atom recorded in
// the output's part table owns the runtime fixups for those bytes.
fn owns_fixups(
    section: &bald_macho_input::MachoSection,
    output: &[OutSec],
    placements: &MachoPlacements,
    oi: usize,
    si: usize,
) -> bool {
    if section.sectname != "__cfstring" {
        return true;
    }
    let atom = AtomId::from_indices_unchecked(oi, si);
    let Some(placement) = placements.get(atom) else {
        return false;
    };
    let parts = &output[placement.out_sec.index()].parts;
    parts
        .binary_search_by_key(&placement.offset, |(_, offset)| *offset)
        .is_ok_and(|i| parts[i].0 == atom)
}
