use bald_macho_ids::{AtomId, InputSectionId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_types::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR,
};
use rayon::prelude::*;

pub mod implicit;

/// Drop the `__eh_frame` entries describing functions that were stripped.
///
/// The section holds no symbols to cut at, so it is one atom rooted whole;
/// without pruning, every FDE survives even when its function does not.
///
/// The format is a flat sequence of length-prefixed entries. An entry whose
/// second word is zero is a CIE (shared frame description); anything else is
/// an FDE, and that word is the distance BACK to its CIE. The function an FDE
/// describes is named by its first relocation, which is why the section can
/// be pruned without decoding any of the DWARF inside it.
///
/// Two things have to be repaired afterwards. The relocations move with their
/// entry, and every surviving FDE's back-pointer has to be recomputed, since
/// the gap between it and its CIE changes as entries are removed.
///
/// A CIE survives only while a kept FDE references it; otherwise its
/// personality relocation must not keep an unused runtime dependency alive.
pub fn prune_eh_frame(objects: &mut [MachoObject], is_live: impl Fn(AtomId) -> bool + Copy + Sync) {
    objects.par_iter_mut().enumerate().for_each(|(oi, obj)| {
        let Some(si) = obj.sections.iter().position(|s| s.sectname == "__eh_frame") else {
            return;
        };
        let sym_live = |obj: &MachoObject, symbol_id: SymbolId| -> bool {
            // Only a symbol DEFINED here can be located in this object's
            // atoms; `sym_sect` means nothing for anything else, and reading
            // it anyway condemns frames whose function is alive elsewhere.
            // The unwinder does not tolerate that: __unwind_info sends it to
            // an FDE offset that is no longer an FDE.
            let Some(sym) = obj.symbols.get(symbol_id.index()) else {
                return true;
            };
            if !sym.is_defined_sect() {
                return true;
            }
            let Some(&ts) = obj.sym_sect.get(symbol_id.index()) else {
                return true;
            };
            is_live(AtomId::from_indices_unchecked(oi, ts.index()))
        };
        let bytes = obj.section_bytes(&obj.sections[si]).to_vec();
        let relocs = std::mem::take(&mut obj.sections[si].relocs);
        let subtractor = if obj.cputype == CPU_TYPE_X86_64 {
            X86_64_RELOC_SUBTRACTOR
        } else {
            ARM64_RELOC_SUBTRACTOR
        };

        // Entry boundaries, and for each whether it is a CIE.
        let mut entries: Vec<(usize, usize, bool)> = Vec::new();
        let mut tail = 0usize;
        let mut malformed = false;
        for entry in bald_eh_frame_read::records(&bytes) {
            let record = match entry {
                Ok(bald_eh_frame_read::Entry::Terminator { offset }) => {
                    tail = offset;
                    break;
                }
                Ok(bald_eh_frame_read::Entry::Record(record))
                    if record.format() == bald_eh_frame_read::Format::Dwarf32 =>
                {
                    record
                }
                _ => {
                    malformed = true;
                    break;
                }
            };
            entries.push((record.offset(), record.end(), record.is_cie()));
            tail = record.end();
        }
        if malformed || entries.is_empty() {
            obj.sections[si].relocs = relocs;
            return; // leave anything unexpected exactly as it was
        }
        // `tail` starts the terminator/alignment bytes after the last record.

        // Locate each relocation's record once without reordering the source
        // list: paired relocations must remain adjacent in the final output.
        // The entry count is the sentinel for terminator/out-of-range bytes.
        let reloc_entries: Vec<_> = relocs
            .iter()
            .map(|r| {
                let address = r.r_address as usize;
                entries.partition_point(|&(_, end, _)| end <= address)
            })
            .collect();
        let mut function_relocs = vec![None; entries.len()];
        for (r, &entry) in relocs.iter().zip(&reloc_entries) {
            if let Some(start) = (r.r_address as usize).checked_sub(8)
                && r.r_type() != subtractor
            {
                let k = match entries.get(entry) {
                    Some(&(record_start, _, _)) if record_start == start => entry,
                    // An interior offset cannot start a different record.
                    Some(&(record_start, _, _)) if start > record_start => continue,
                    // +8 can lie outside an unexpectedly short record, even
                    // in the terminator. Preserve the exact-field match there.
                    _ => match entries.binary_search_by_key(&start, |&(start, _, _)| start) {
                        Ok(k) => k,
                        Err(_) => continue,
                    },
                };
                // Match the exact field even for a short unexpected record.
                function_relocs[k].get_or_insert(r);
            }
        }

        // An FDE lives if the function its first relocation names does.
        let mut keep: Vec<bool> = Vec::with_capacity(entries.len());
        for (k, &(_, _, is_cie)) in entries.iter().enumerate() {
            if is_cie {
                keep.push(false);
                continue;
            }
            // An FDE names its function in `pc_begin`, the field at +8, as a
            // SUBTRACTOR against the section anchor paired with an UNSIGNED
            // naming the function. Only the non-SUBTRACTOR relocation at
            // exactly that offset says whose frame this is; any other (e.g.
            // the LSDA pointer) would judge it by the wrong symbol.
            //
            // With no such relocation the FDE is KEPT: a wrong keep costs
            // bytes, a wrong drop leaves a DWARF-mode compact-unwind entry
            // pointing at an FDE that is gone.
            let mut alive = true;
            if let Some(r) = function_relocs[k] {
                if r.is_extern() {
                    alive = sym_live(obj, SymbolId::from_raw(r.symbolnum()));
                } else if let Some(section_id) = InputSectionId::from_macho_ordinal(r.symbolnum()) {
                    alive = is_live(AtomId::new(ObjectId::from_usize_unchecked(oi), section_id));
                }
            }
            keep.push(alive);
        }
        // Mark CIEs from the live FDE set. Leave malformed back-pointers
        // untouched so the later decoder can report them deliberately.
        for (k, &(start, _, is_cie)) in entries.iter().enumerate() {
            if is_cie || !keep[k] {
                continue;
            }
            let pointer = u32::from_le_bytes(bytes[start + 4..start + 8].try_into().unwrap());
            let Some(cie_start) = (start + 4).checked_sub(pointer as usize) else {
                obj.sections[si].relocs = relocs;
                return;
            };
            let Ok(cie) = entries.binary_search_by_key(&cie_start, |&(start, _, _)| start) else {
                obj.sections[si].relocs = relocs;
                return;
            };
            if !entries[cie].2 {
                obj.sections[si].relocs = relocs;
                return;
            }
            keep[cie] = true;
        }
        if keep.iter().all(|&k| k) {
            obj.sections[si].relocs = relocs;
            return; // nothing to do, and no rewrite to pay for
        }

        // Rebuild, recording where each entry moved.
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        // Relocations already identify entries by index. Keep their new offsets
        // in that same order instead of hashing the old offset for each use.
        // Dropped entries have a slot too; only kept entries may use it.
        let mut moved = Vec::with_capacity(entries.len());
        for (k, &(start, end, _)) in entries.iter().enumerate() {
            moved.push(out.len());
            if !keep[k] {
                continue;
            }
            out.extend_from_slice(&bytes[start..end]);
        }
        // Layout padding after a section whose size is no longer aligned
        // would read as a zero-length terminator and truncate the table. As
        // an assembler does, keep the padding INSIDE the last entry by growing
        // its length; trailing zeros there are DW_CFA_nop.
        let align = 1usize << obj.sections[si].align_pow2.max(2);
        let pad = (align - out.len() % align) % align;
        if pad != 0
            && let Some(last) = keep.iter().rposition(|&kept| kept)
        {
            let new_start = moved[last];
            let len = u32::from_le_bytes(out[new_start..new_start + 4].try_into().unwrap());
            let grown = len + pad as u32;
            out[new_start..new_start + 4].copy_from_slice(&grown.to_le_bytes());
            out.resize(out.len() + pad, 0);
        }
        out.extend_from_slice(&bytes[tail..]);

        // A SUBTRACTOR field (`func - .` against the section-start label)
        // stores -(its offset within the section), so moving the entry must
        // move that addend with it.
        let mut adjustments: Vec<_> = relocs
            .iter()
            .zip(&reloc_entries)
            .filter(|(r, k)| r.r_type() == subtractor && keep.get(**k).copied().unwrap_or(false))
            .collect();
        // Write in entry order (stable, so ties keep relocation order) in
        // case fields overlap.
        adjustments.sort_by_key(|(_, k)| **k);
        for (r, &k) in adjustments {
            let (start, _, _) = entries[k];
            let new_start = moved[k];
            let delta = new_start as i64 - start as i64;
            if delta == 0 {
                continue;
            }
            let a = r.r_address as usize;
            let at = new_start + (a - start);
            match r.field_width() {
                8 => {
                    let v = i64::from_le_bytes(out[at..at + 8].try_into().unwrap());
                    out[at..at + 8].copy_from_slice(&(v - delta).to_le_bytes());
                }
                4 => {
                    let v = i32::from_le_bytes(out[at..at + 4].try_into().unwrap());
                    out[at..at + 4].copy_from_slice(&((v as i64 - delta) as i32).to_le_bytes());
                }
                _ => {}
            }
        }

        // An FDE's back-pointer is the distance from the pointer FIELD to the
        // start of its CIE, so both ends moving means it must be recomputed.
        for (k, &(start, _, is_cie)) in entries.iter().enumerate() {
            if is_cie || !keep[k] {
                continue;
            }
            let new_start = moved[k];
            let old_ptr = u32::from_le_bytes(bytes[start + 4..start + 8].try_into().unwrap());
            let Some(old_cie) = (start + 4).checked_sub(old_ptr as usize) else {
                continue;
            };
            let Ok(cie) = entries.binary_search_by_key(&old_cie, |&(start, _, _)| start) else {
                continue;
            };
            if !keep[cie] {
                continue;
            }
            let new_cie = moved[cie];
            let new_ptr = ((new_start + 4) - new_cie) as u32;
            out[new_start + 4..new_start + 8].copy_from_slice(&new_ptr.to_le_bytes());
        }

        // Relocations follow their entry to its new place.
        let mut kept_relocs: Vec<RelocationInfo> = Vec::with_capacity(relocs.len());
        for (mut r, k) in relocs.into_iter().zip(reloc_entries) {
            if !keep.get(k).copied().unwrap_or(false) {
                continue;
            }
            let (start, _, _) = entries[k];
            let new_start = moved[k];
            r.r_address = (new_start + (r.r_address as usize - start)) as i32;
            kept_relocs.push(r);
        }

        let sec = &mut obj.sections[si];
        sec.size = out.len() as u64;
        sec.rewritten = Some(out);
        sec.relocs = kept_relocs;
    });
}

/// GOT relocations address a pointer slot. The CIE must tell the unwinder to
/// dereference that slot before calling the personality function.
pub fn validate_personalities(object: &MachoObject<'_>) -> anyhow::Result<()> {
    for section in object
        .sections
        .iter()
        .filter(|s| s.sectname == "__eh_frame")
    {
        if !section.relocs.iter().any(|r| {
            if object.cputype == CPU_TYPE_X86_64 {
                matches!(
                    r.r_type(),
                    bald_macho_types::X86_64_RELOC_GOT | bald_macho_types::X86_64_RELOC_GOT_LOAD
                )
            } else {
                r.r_type() == bald_macho_types::ARM64_RELOC_POINTER_TO_GOT
            }
        }) {
            continue;
        }
        for entry in bald_eh_frame_read::records(object.section_bytes(section)) {
            let Ok(bald_eh_frame_read::Entry::Record(record)) = entry else {
                continue;
            };
            if !record.is_cie() {
                continue;
            }
            let Some((at, encoding)) =
                bald_macho_unwind::cie_encodings(record.body()).and_then(|e| e.personality)
            else {
                continue;
            };
            let pointer = record.end() - record.body().len() + at;
            if encoding & 0x80 == 0
                && section.relocs.iter().any(|r| {
                    r.r_address as usize == pointer
                        && if object.cputype == CPU_TYPE_X86_64 {
                            matches!(
                                r.r_type(),
                                bald_macho_types::X86_64_RELOC_GOT
                                    | bald_macho_types::X86_64_RELOC_GOT_LOAD
                            )
                        } else {
                            r.r_type() == bald_macho_types::ARM64_RELOC_POINTER_TO_GOT
                        }
                })
            {
                anyhow::bail!(
                    "{}: unexpected personality encoding {encoding:#x}",
                    object.name
                );
            }
        }
    }
    Ok(())
}
