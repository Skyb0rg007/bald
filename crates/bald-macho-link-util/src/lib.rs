use anyhow::Result;
use bald_binary_read::{FixedRecord, read_u32_le};
use bald_error::InternalErrorExt as _;
use bald_macho::{
    ARM64_RELOC_AUTHENTICATED_POINTER, ARM64_RELOC_UNSIGNED, LC_UUID, S_THREAD_LOCAL_VARIABLES,
};
use bald_macho_core::{MachoPlacements, OutSec, SegOut};
use bald_macho_dyld::{Bind, Rebase};
use bald_macho_ids::{AtomId, DylibOrdinal, InputSymbolId, ObjectId, OutputSegmentId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_loh::{import_ord, reloc_is_import};
use bald_macho_names::{NameId, ObjectNames};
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

/// Byte offset of the 16-byte payload of the LC_UUID load command.
///
/// Walks the commands rather than trusting a computed position: the command
/// set varies with output kind, chained-vs-classic fixups and dylib count, and
/// a stale offset here would silently stamp the UUID over something else.
pub fn find_uuid_field(out: &[u8]) -> Option<usize> {
    let ncmds = read_u32_le(out, 16)? as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = read_u32_le(out, off)?;
        let size = read_u32_le(out, off.checked_add(4)?)? as usize;
        if size < 8 {
            return None;
        }
        if cmd == LC_UUID && off.checked_add(24)? <= out.len() {
            return off.checked_add(8);
        }
        off = off.checked_add(size)?;
    }
    None
}

/// Inputs used to find in-image pointers that dyld must slide.
pub struct RebaseInputs<'a> {
    pub out_sections: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
    pub imports: &'a FxHashMap<NameId, DylibOrdinal>,
    pub text_segment_index: OutputSegmentId,
    pub data_segments: &'a [SegOut],
    pub image_base: u64,
    pub text_vmsize: u64,
}

pub fn collect_rebases(input: &RebaseInputs<'_>) -> Result<Vec<Rebase>> {
    let &RebaseInputs {
        out_sections,
        placements,
        objects,
        object_names,
        imports,
        text_segment_index,
        data_segments,
        image_base,
        text_vmsize,
    } = input;
    let data_vmaddr = image_base + text_vmsize;
    // Each object's entries depend on it alone; keep object order.
    let per_object: Vec<Vec<_>> =
        (objects
            .par_iter()
            .enumerate()
            .map(|(oi, obj)| -> Result<Vec<_>> {
                let mut rebases = Vec::new();
                let object_id = ObjectId::from_usize_unchecked(oi);
                for (si, sec) in obj.sections.iter().enumerate() {
                    let Some(pl) = placements.get(AtomId::from_indices_unchecked(oi, si)) else {
                        continue;
                    };
                    if out_sections[pl.out_sec.index()].zerofill {
                        continue;
                    }
                    // A thread-local descriptor holds { thunk, key, offset }: the thunk
                    // is BOUND (to __tlv_bootstrap) and the offset is rewritten to a
                    // region-relative value after relocation — neither is a pointer
                    // dyld should slide, so nothing in this section is rebased.
                    if sec.sect_type() == S_THREAD_LOCAL_VARIABLES {
                        continue;
                    }
                    // Debug data is not slid at runtime: a debugger applies the
                    // slide itself, and ld64 emits no fixups for it. Rebasing it
                    // would also corrupt chained fixups, whose `next` counts 4-byte
                    // strides that DWARF's unaligned address fields cannot meet.
                    if matches!(
                        out_sections[pl.out_sec.index()].segname.as_str(),
                        "__DWARF" | "__LLVM"
                    ) {
                        continue;
                    }
                    let out_addr = out_sections[pl.out_sec.index()].addr + pl.offset;
                    for r in &sec.relocs {
                        // An authenticated pointer is an 8-byte data pointer too;
                        // what differs is that dyld signs it.
                        let authed = r.r_type() == ARM64_RELOC_AUTHENTICATED_POINTER;
                        if (r.r_type() != ARM64_RELOC_UNSIGNED && !authed) || r.field_width() != 8 {
                            continue;
                        }
                        // Lifted from the INPUT's field: relocation has already
                        // replaced the output slot with the resolved address.
                        let auth = if authed {
                            let b = obj.section_bytes(sec);
                            let at = r.r_address as usize;
                            let f = relocation_field(b, at)?.u64_le::<0>();
                            Some(bald_macho_chain_encoding::decode_auth(f).0)
                        } else {
                            None
                        };
                        if r.is_extern() {
                            let symbol_id = SymbolId::from_raw(r.symbolnum());
                            let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
                            if reloc_is_import(obj, *r, name, imports) {
                                continue; // bound, not rebased
                            }
                        }
                        let field_addr = out_addr + r.r_address as u64;
                        // __TEXT is mapped read-only; dyld cannot slide it.
                        if field_addr < data_vmaddr {
                            continue;
                        }
                        let Some((seg, seg_base)) =
                            data_segment(data_segments, text_segment_index, field_addr)
                        else {
                            continue;
                        };
                        rebases.push(Rebase {
                            seg,
                            seg_off: field_addr - seg_base,
                            auth,
                        });
                    }
                }
                Ok(rebases)
            }))
        .collect::<Result<_>>()?;
    Ok(per_object.into_iter().flatten().collect())
}

pub struct DirectBindInputs<'a> {
    pub out_sections: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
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
                    let Some(pl) = placements.get(AtomId::from_indices_unchecked(oi, si)) else {
                        continue;
                    };
                    if out_secs[pl.out_sec.index()].zerofill {
                        continue;
                    }
                    // Debug data is never fixed up at load time; see
                    // collect_rebases. Accelerator tables reach undefined symbols.
                    if matches!(
                        out_secs[pl.out_sec.index()].segname.as_str(),
                        "__DWARF" | "__LLVM"
                    ) {
                        continue;
                    }
                    let out_addr = out_secs[pl.out_sec.index()].addr + pl.offset;
                    for r in &sec.relocs {
                        // An authenticated pointer is an 8-byte data pointer too;
                        // what differs is that dyld signs it.
                        let authed = r.r_type() == ARM64_RELOC_AUTHENTICATED_POINTER;
                        if (r.r_type() != ARM64_RELOC_UNSIGNED && !authed) || r.field_width() != 8 {
                            continue;
                        }
                        if !r.is_extern() {
                            continue;
                        }
                        // Lifted from the INPUT's field: relocation has already
                        // replaced the output slot with the resolved address.
                        let auth_and_addend = if authed {
                            let b = obj.section_bytes(sec);
                            let at = r.r_address as usize;
                            let f = relocation_field(b, at)?.u64_le::<0>();
                            Some(bald_macho_chain_encoding::decode_auth(f))
                        } else {
                            None
                        };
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
                                name: obj.sym_name(&obj.symbols[symbol_id.index()]).to_vec(),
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
