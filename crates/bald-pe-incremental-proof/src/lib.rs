//! The narrow contribution proof shared by recording and fixed-layout replay.
use bald_cache_codec::{write_blob as blob, write_usize as put};
use bald_coff::CoffObject;
use bald_pe_incremental_debug as advanced;
fn hash(bytes: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0, bytes)
}
#[derive(Clone)]
pub struct Slot {
    pub section: usize,
    pub output: usize,
    pub len: usize,
    pub capacity: usize,
    pub fill: u32,
    pub windows: Vec<(usize, usize)>,
    /// The section's data CRC in the PDB, and where the DBI stream keeps
    /// it (`bald_pdb_dbi::crc_positions`; 0 for none).
    pub crc: u32,
    pub crc_at: [usize; 2],
}
pub struct DebugSlot {
    pub range: bald_pdb_model::C13Patch,
    pub digest: [u8; 16],
}
pub fn shape(object: &CoffObject<'_>, slots: &[Slot], debug: &[DebugSlot]) -> Option<[u8; 16]> {
    let mut proof = Vec::new();
    let mut by_section = vec![None; object.sections.len()];
    for slot in slots {
        let entry = by_section.get_mut(slot.section)?;
        if entry.replace(slot).is_some() {
            return None;
        }
    }
    let mut debug_sections = vec![Vec::new(); object.sections.len()];
    for slot in debug {
        debug_sections
            .get_mut(slot.range.section)?
            .push(&slot.range);
    }
    for ranges in &mut debug_sections {
        ranges.sort_unstable_by_key(|r| r.input);
    }
    advanced::prove_header(&mut proof, object);
    for (si, sh) in object.sections.iter().enumerate() {
        blob(&mut proof, object.section_name_at(si));
        let slot = by_section[si];
        let bytes = object.section_data(sh);
        let size = if let Some(slot) = slot {
            if bald_pe_write_plan::incremental_slot(object, si) as usize != slot.capacity {
                return None;
            }
            for &(a, b) in &slot.windows {
                proof.extend_from_slice(&hash(bytes.get(a..b)?).to_le_bytes());
            }
            slot.capacity
        } else {
            let ranges = &debug_sections[si];
            let mut at = 0;
            for range in ranges {
                if object.section_name_at(si) != b".debug$S" || range.input < at {
                    return None;
                }
                proof.extend_from_slice(&hash(bytes.get(at..range.input)?).to_le_bytes());
                put(&mut proof, range.input);
                put(&mut proof, range.len);
                at = range.input.checked_add(range.len)?;
            }
            proof.extend_from_slice(&hash(bytes.get(at..)?).to_le_bytes());
            sh.size_of_raw_data as usize
        };
        advanced::prove_section(&mut proof, sh, size);
        let relocations = object.relocs(si);
        put(&mut proof, relocations.len());
        for reloc in relocations {
            put(&mut proof, reloc.virtual_address as usize);
            put(&mut proof, reloc.symbol.index());
            put(&mut proof, reloc.rtype as usize);
        }
    }
    // A section definition's length and checksum may change with a patched
    // slot or C13 range.
    advanced::prove_symbols(&mut proof, object, |section, aux| {
        if let Some(slot) = by_section.get(section).copied().flatten() {
            aux.get_mut(..4)?
                .copy_from_slice(&(slot.capacity as u32).to_le_bytes());
            aux.get_mut(8..12)?.fill(0);
        }
        if debug_sections.get(section).is_some_and(|r| !r.is_empty()) {
            aux.get_mut(8..12)?.fill(0);
        }
        Some(())
    })?;
    Some(hash(&proof).to_le_bytes())
}
pub fn write_slot(out: &mut Vec<u8>, slot: &Slot) {
    for n in [
        slot.section,
        slot.output,
        slot.len,
        slot.capacity,
        slot.fill as usize,
        slot.windows.len(),
    ] {
        put(out, n);
    }
    for &(a, b) in &slot.windows {
        put(out, a);
        put(out, b);
    }
    for n in [slot.crc as usize, slot.crc_at[0], slot.crc_at[1]] {
        put(out, n);
    }
}
