use bald_macho::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR,
};
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

/// Drop the `__eh_frame` entries describing functions that were stripped.
///
/// The section is one indivisible unit as far as everything else is
/// concerned: it holds no symbols to cut at, so it cannot be split into atoms
/// the way code and data are, and it is rooted whole. That meant every FDE an
/// input contributed survived into the image even when its function did not —
/// 97 KB on a dead-stripped Rust link against ld64's 32 KB, the single
/// largest remaining difference.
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
/// CIEs are always kept. There are two of them in a 60 KB section, so
/// deciding which are still referenced is not worth the risk of getting it
/// wrong.
pub fn prune_eh_frame(objects: &mut [MachoObject], is_live: impl Fn(AtomId) -> bool + Copy + Sync) {
    // Each object's frames are pruned independently.
    objects.par_iter_mut().enumerate().for_each(|(oi, obj)| {
        let Some(si) = obj.sections.iter().position(|s| s.sectname == "__eh_frame") else {
            return;
        };
        // Whether the atom holding a symbol survived.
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
        let bytes: Vec<u8> = {
            let sec = &obj.sections[si];
            obj.section_bytes(sec).to_vec()
        };
        let relocs = std::mem::take(&mut obj.sections[si].relocs);
        let subtractor = if obj.cputype == CPU_TYPE_X86_64 {
            X86_64_RELOC_SUBTRACTOR
        } else {
            ARM64_RELOC_SUBTRACTOR
        };

        // Entry boundaries, and for each whether it is a CIE.
        let mut entries: Vec<(usize, usize, bool)> = Vec::new(); // (start, end, is_cie)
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
        for r in &relocs {
            if let Some(start) = (r.r_address as usize).checked_sub(8)
                && r.r_type() != subtractor
                && let Ok(k) = entries.binary_search_by_key(&start, |&(start, _, _)| start)
            {
                // Match the exact field even for a short unexpected record,
                // preserving the previous lookup's conservative behavior.
                function_relocs[k].get_or_insert(r);
            }
        }

        // An FDE lives if the function its first relocation names does.
        let mut keep: Vec<bool> = Vec::with_capacity(entries.len());
        for (k, &(_, _, is_cie)) in entries.iter().enumerate() {
            if is_cie {
                keep.push(true);
                continue;
            }
            // The function reference is encoded as a DIFFERENCE — a
            // SUBTRACTOR naming the section anchor, paired with an UNSIGNED
            // naming the function. Taking the first relocation in the entry
            // reads the anchor, which is always live, so nothing was ever
            // pruned. It is the UNSIGNED half that says whose frame this is.
            // An FDE names its function in `pc_begin`, the field at +8.
            // Only a relocation AT THAT OFFSET says whose frame this is.
            //
            // Anything looser is a guess. Taking the first relocation in the
            // entry picks up the augmentation's LSDA pointer, because Mach-O
            // stores relocations in descending address order. Taking the
            // lowest-addressed one is right only while every FDE has a
            // relocation there at all — an FDE whose pc_begin is encoded
            // pc-relative has none, and then the LSDA is the lowest and the
            // frame is judged by the wrong symbol's liveness.
            //
            // With no relocation at +8 the FDE is KEPT. Guessing wrong in
            // that direction costs bytes; guessing wrong the other way
            // leaves a live function whose DWARF-mode compact-unwind entry
            // points at an FDE that is no longer there, and the unwinder
            // reads a CIE as a frame.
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
        if keep.iter().all(|&k| k) {
            obj.sections[si].relocs = relocs;
            return; // nothing to do, and no rewrite to pay for
        }

        // Rebuild, recording where each entry moved.
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut moved: FxHashMap<usize, usize> = FxHashMap::default();
        for (k, &(start, end, _)) in entries.iter().enumerate() {
            if !keep[k] {
                continue;
            }
            moved.insert(start, out.len());
            out.extend_from_slice(&bytes[start..end]);
        }
        // Sections are concatenated with alignment padding between them, and
        // a run of zeros reads as a zero LENGTH — which terminates the
        // section. Dropping whole entries leaves a size that is no longer a
        // multiple of the alignment, so the padding the layout then inserts
        // truncated the table: a walk that used to reach 1455 FDEs stopped
        // after 45, and every function past that point lost its unwind info.
        //
        // The fix is the one an assembler uses: keep the padding INSIDE the
        // last entry by growing its length. Trailing zero bytes there are
        // DW_CFA_nop, which the unwinder skips.
        let align = 1usize << obj.sections[si].align_pow2.max(2);
        let pad = (align - out.len() % align) % align;
        if pad != 0
            && let Some(&last) = entries
                .iter()
                .enumerate()
                .rev()
                .find(|(k, _)| keep[*k])
                .map(|(_, e)| e)
                .as_ref()
            && let Some(&new_start) = moved.get(&last.0)
        {
            let len = u32::from_le_bytes(out[new_start..new_start + 4].try_into().unwrap());
            let grown = len + pad as u32;
            out[new_start..new_start + 4].copy_from_slice(&grown.to_le_bytes());
            out.resize(out.len() + pad, 0);
        }
        out.extend_from_slice(&bytes[tail..]);

        // Every field here is a DIFFERENCE against its own address, and the
        // assembler stored the half it could know: `pc_begin` is `func - .`,
        // emitted as a SUBTRACTOR against the section-start label with the
        // field holding -(offset of the field within the section). Moving the
        // entry changes that offset, so the stored addend has to move with
        // it — otherwise the relocation resolves `func` to wherever the entry
        // USED to be, and the unwinder cannot find a frame for a function
        // whose FDE is present and correct in every other respect.
        let mut adjustments: Vec<_> = relocs
            .iter()
            .zip(&reloc_entries)
            .filter(|(r, k)| r.r_type() == subtractor && keep.get(**k).copied().unwrap_or(false))
            .collect();
        // Preserve the former entry-then-relocation write order, even for
        // unusual overlapping fields. Stable sorting retains ties.
        adjustments.sort_by_key(|(_, k)| **k);
        for (r, &k) in adjustments {
            let (start, _, _) = entries[k];
            let Some(&new_start) = moved.get(&start) else {
                continue;
            };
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
            let Some(&new_start) = moved.get(&start) else {
                continue;
            };
            let old_ptr = u32::from_le_bytes(bytes[start + 4..start + 8].try_into().unwrap());
            let Some(old_cie) = (start + 4).checked_sub(old_ptr as usize) else {
                continue;
            };
            let Some(&new_cie) = moved.get(&old_cie) else {
                continue;
            };
            let new_ptr = ((new_start + 4) - new_cie) as u32;
            out[new_start + 4..new_start + 8].copy_from_slice(&new_ptr.to_le_bytes());
        }

        // Relocations follow their entry to its new place.
        let mut kept_relocs: Vec<RelocationInfo> = Vec::with_capacity(relocs.len());
        for (r, k) in relocs.into_iter().zip(reloc_entries) {
            let a = r.r_address as usize;
            if k == entries.len() {
                continue;
            }
            if !keep[k] {
                continue;
            }
            let (start, _, _) = entries[k];
            let Some(&new_start) = moved.get(&start) else {
                continue;
            };
            let mut r = r;
            r.r_address = (new_start + (a - start)) as i32;
            kept_relocs.push(r);
        }

        let sec = &mut obj.sections[si];
        sec.size = out.len() as u64;
        sec.rewritten = Some(out);
        sec.relocs = kept_relocs;
    });
}
