//! Mach-O relocation target address resolution.

use anyhow::{Result, bail};
use bald_macho::RelocationInfo;
use bald_macho_core::{Def, MachoPlacements, OutSec};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use rustc_hash::FxHashMap;

pub fn final_addr(
    out_secs: &[OutSec],
    placements: &MachoPlacements,
    objects: &[MachoObject],
    def: Def,
) -> u64 {
    match def {
        Def::Section { obj, sect, value } => {
            let Some(pl) = placements.get(AtomId::new(obj, sect)) else {
                return 0;
            };
            let os = &out_secs[pl.out_sec.index()];
            let in_sec = &objects[obj.index()].sections[sect.index()];
            os.addr + pl.offset + (value - in_sec.addr)
        }
        Def::Common { addr } => addr,
    }
}

pub fn section_out_addr(
    out_secs: &[OutSec],
    placements: &MachoPlacements,
    obj: ObjectId,
    sect: InputSectionId,
) -> Option<u64> {
    let pl = placements.get(AtomId::new(obj, sect))?;
    Some(out_secs[pl.out_sec.index()].addr + pl.offset)
}

pub fn addr_in_object(
    out_secs: &[OutSec],
    placements: &MachoPlacements,
    objects: &[MachoObject],
    oi: ObjectId,
    value: u64,
) -> Option<u64> {
    let obj = objects.get(oi.index())?;
    for (si, sec) in obj.sections.iter().enumerate() {
        if sec.size > 0 && value >= sec.addr && value < sec.addr + sec.size {
            let pl = placements.get(AtomId::new(oi, InputSectionId::from_usize_unchecked(si)))?;
            return Some(out_secs[pl.out_sec.index()].addr + pl.offset + (value - sec.addr));
        }
    }
    None
}

pub fn section_in_addr(objects: &[MachoObject], oi: ObjectId, r: RelocationInfo) -> u64 {
    if r.is_extern() {
        return 0;
    }
    let Some(section_id) = InputSectionId::from_macho_ordinal(r.symbolnum()) else {
        return 0;
    };
    objects[oi.index()]
        .sections
        .get(section_id.index())
        .map_or(0, |s| s.addr)
}

pub fn reloc_target(
    out_secs: &[OutSec],
    placements: &MachoPlacements,
    objects: &[MachoObject],
    object_names: &ObjectNames,
    globals: &FxHashMap<NameId, Def>,
    oi: ObjectId,
    r: RelocationInfo,
) -> Result<u64> {
    let obj = &objects[oi.index()];
    if r.is_extern() {
        let symbol_id = SymbolId::from_raw(r.symbolnum());
        let sym = &obj.symbols[symbol_id.index()];
        if sym.is_defined_sect() {
            if sym.is_weak_def()
                && sym.is_ext()
                && let Some(&def) =
                    globals.get(&object_names.get(InputSymbolId::new(oi, symbol_id)))
            {
                return Ok(final_addr(out_secs, placements, objects, def));
            }
            let def = Def::Section {
                obj: oi,
                sect: obj.sym_sect[symbol_id.index()],
                value: sym.n_value,
            };
            return Ok(final_addr(out_secs, placements, objects, def));
        }
        let name = object_names.get(InputSymbolId::new(oi, symbol_id));
        match globals.get(&name) {
            Some(&def) => Ok(final_addr(out_secs, placements, objects, def)),
            None => bail!(
                "{}: undefined symbol {}",
                obj.name,
                String::from_utf8_lossy(obj.sym_name(sym))
            ),
        }
    } else {
        let sect = InputSectionId::from_macho_ordinal(r.symbolnum())
            .ok_or_else(|| anyhow::anyhow!("{}: relocation has section ordinal zero", obj.name))?;
        section_out_addr(out_secs, placements, oi, sect)
            .ok_or_else(|| anyhow::anyhow!("{}: reloc to unplaced section", obj.name))
    }
}
