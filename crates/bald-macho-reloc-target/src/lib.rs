//! Mach-O relocation target address resolution.

pub mod liveness;

use anyhow::{Result, bail};
use bald_macho_core::{Def, MachoPlacements, OutSec};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames, diagnostic_symbol};
use bald_macho_types::RelocationInfo;
use rustc_hash::FxHashMap;
use std::sync::{Arc, Mutex, OnceLock};
type AddressRanges = Arc<Vec<OnceLock<Vec<(u64, u64, usize)>>>>;
type AddressQueries = Arc<Mutex<Vec<(ObjectId, u64)>>>;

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
        Def::Absolute { value } => value,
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

/// Each object's nonempty sections as `(start, end, index)`, by address,
/// built on the object's first lookup. An object's sections never overlap,
/// so a value lies in at most one.
#[derive(Clone)]
pub struct SectionIndex<'a> {
    objects: &'a [MachoObject<'a>],
    ranges: AddressRanges,
    queries: Option<AddressQueries>,
}

impl<'a> SectionIndex<'a> {
    /// A job-local query ledger sharing the immutable interval index.
    pub fn tracking(&self) -> Self {
        Self {
            queries: Some(std::sync::Arc::default()),
            ..self.clone()
        }
    }
    pub fn queries(&self) -> Vec<(ObjectId, u64)> {
        self.queries.as_ref().map_or_else(Vec::new, |q| {
            q.lock().unwrap_or_else(|e| e.into_inner()).clone()
        })
    }

    pub fn new(objects: &'a [MachoObject<'a>]) -> Self {
        Self {
            objects,
            ranges: std::sync::Arc::new(
                objects.iter().map(|_| std::sync::OnceLock::new()).collect(),
            ),
            queries: None,
        }
    }

    /// Where `value`, an address in object `oi`'s own address space, lands in
    /// the output, through the atom that holds it.
    pub fn addr_in_object(
        &self,
        out_secs: &[OutSec],
        placements: &MachoPlacements,
        oi: ObjectId,
        value: u64,
    ) -> Option<u64> {
        self.lookup(out_secs, placements, oi, value, None)
    }

    pub fn addr_in_input_section(
        &self,
        out_secs: &[OutSec],
        placements: &MachoPlacements,
        oi: ObjectId,
        value: u64,
        input: InputSectionId,
    ) -> Option<u64> {
        self.lookup(out_secs, placements, oi, value, Some(input))
    }

    fn lookup(
        &self,
        out_secs: &[OutSec],
        placements: &MachoPlacements,
        oi: ObjectId,
        value: u64,
        input: Option<InputSectionId>,
    ) -> Option<u64> {
        if let Some(queries) = &self.queries {
            queries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((oi, value));
        }
        let ranges = self.ranges.get(oi.index())?.get_or_init(|| {
            let object = &self.objects[oi.index()];
            let mut ranges: Vec<_> = (object.sections.iter().enumerate())
                .filter(|(_, sec)| sec.size > 0)
                .map(|(si, sec)| (sec.addr, sec.addr.saturating_add(sec.size), si))
                .collect();
            ranges.sort_unstable();
            ranges
        });
        let at = ranges
            .partition_point(|&(start, _, _)| start <= value)
            .checked_sub(1)?;
        let (start, end, si) = ranges[at];
        if value >= end
            || input
                .is_some_and(|input| self.objects[oi.index()].sections[si].input_section != input)
        {
            return None;
        }
        let pl = placements.get(AtomId::new(oi, InputSectionId::from_usize_unchecked(si)))?;
        Some(out_secs[pl.out_sec.index()].addr + pl.offset + (value - start))
    }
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

/// A section-based relocation into a literal section (C strings or
/// fixed-size literals) must point inside the piece it names, `target`
/// being the in-object address it means: those sections are cut into
/// pieces by content, and one outside names no piece. ld64.lld refuses
/// it the same way.
pub fn check_literal_target(
    objects: &[MachoObject],
    oi: ObjectId,
    r: RelocationInfo,
    target: i128,
) -> Result<()> {
    const LITERALS: [u32; 4] = [0x2, 0x3, 0x4, 0xe]; // C strings, 4, 8, 16 bytes
    let object = &objects[oi.index()];
    let section = InputSectionId::from_macho_ordinal(r.symbolnum())
        .filter(|_| !r.is_extern())
        .and_then(|id| object.sections.get(id.index()))
        .filter(|section| LITERALS.contains(&section.sect_type()));
    if let Some(section) = section {
        let start = i128::from(section.addr);
        if !(start..start + i128::from(section.size)).contains(&target) {
            bail!(
                "{}:({}): offset is outside the section",
                object.name,
                section.sectname
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct RelocTargetContext<'a> {
    pub out_secs: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub demangle: bool,
}

pub fn reloc_target(
    context: &RelocTargetContext<'_>,
    oi: ObjectId,
    r: RelocationInfo,
) -> Result<u64> {
    let RelocTargetContext {
        out_secs,
        placements,
        objects,
        object_names,
        globals,
        demangle,
    } = context;
    let obj = &objects[oi.index()];
    if r.is_extern() {
        let symbol_id = SymbolId::from_raw(r.symbolnum());
        let sym = &obj.symbols[symbol_id.index()];
        if sym.is_absolute() {
            return Ok(sym.n_value);
        }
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
                diagnostic_symbol(obj.sym_name(sym), *demangle)
            ),
        }
    } else {
        let sect = InputSectionId::from_macho_ordinal(r.symbolnum())
            .ok_or_else(|| anyhow::anyhow!("{}: relocation has section ordinal zero", obj.name))?;
        section_out_addr(out_secs, placements, oi, sect)
            .ok_or_else(|| anyhow::anyhow!("{}: reloc to unplaced section", obj.name))
    }
}

/// `reloc_target`, except that a symbol this object defines resolves to
/// this object's own copy even when resolution chose another copy of a
/// weak definition. An `__eh_frame` FDE describes the code beside it: with
/// several copies of a weak function placed, each copy's FDE must name that
/// copy, or its compact-unwind entry finds no FDE at its address.
pub fn own_reloc_target(
    context: &RelocTargetContext<'_>,
    oi: ObjectId,
    r: RelocationInfo,
) -> Result<u64> {
    let obj = &context.objects[oi.index()];
    if r.is_extern() {
        let symbol_id = SymbolId::from_raw(r.symbolnum());
        let sym = &obj.symbols[symbol_id.index()];
        if sym.is_defined_sect() {
            let def = Def::Section {
                obj: oi,
                sect: obj.sym_sect[symbol_id.index()],
                value: sym.n_value,
            };
            return Ok(final_addr(
                context.out_secs,
                context.placements,
                context.objects,
                def,
            ));
        }
    }
    reloc_target(context, oi, r)
}
