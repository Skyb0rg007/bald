//! Allocate indirection only when the placed image proves a GOT load cannot relax.
use bald_macho_core::{Def, MachoPlacements, OutSec};
use bald_macho_ids::{AtomId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::SyntheticSections;
use bald_macho_names::{NameId, ObjectNames};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Slots<'a> {
    pub imports: &'a [NameId],
    pub names: &'a mut Vec<NameId>,
    pub defs: &'a mut Vec<Option<Def>>,
    pub owners: &'a mut Vec<Option<InputSymbolId>>,
}

/// The common case needs no relocation walk or allocation. All targets in a
/// compact image are reachable (the assembler requires GOT_LOAD addends zero).
pub fn extend(
    outputs: &[OutSec],
    placements: &MachoPlacements,
    objects: &[MachoObject<'_>],
    names: &ObjectNames,
    globals: &FxHashMap<NameId, Def>,
    synthetic: &SyntheticSections,
    slots: Slots<'_>,
) -> usize {
    let begin = outputs.iter().map(|s| s.addr).min().unwrap_or(0);
    let end = outputs.iter().map(|s| s.addr.saturating_add(s.size)).max().unwrap_or(0);
    if end.saturating_sub(begin) <= i32::MAX as u64 {
        return 0;
    }
    let mut seen: FxHashSet<_> = slots.names.iter().copied().zip(slots.owners.iter().copied()).collect();
    seen.extend(slots.imports.iter().map(|&name| (name, None)));
    let initial = slots.names.len();
    for (oi, object) in objects.iter().enumerate() {
        let object_id = ObjectId::from_usize_unchecked(oi);
        for (si, section) in object.sections.iter().enumerate() {
            let Some(place) = placements.get(AtomId::from_indices_unchecked(oi, si)) else {
                continue;
            };
            for r in &section.relocs {
                if !r.is_extern() || r.r_type() != bald_macho_types::X86_64_RELOC_GOT_LOAD {
                    continue;
                }
                let symbol_id = SymbolId::from_raw(r.symbolnum());
                let symbol = &object.symbols[symbol_id.index()];
                let input = InputSymbolId::new(object_id, symbol_id);
                let name = names.get(input);
                let owner = (!symbol.is_ext()).then_some(input);
                if seen.contains(&(name, owner)) {
                    continue;
                }
                let own = symbol.is_defined_sect().then(|| Def::Section {
                    obj: object_id,
                    sect: object.sym_sect[symbol_id.index()],
                    value: symbol.n_value,
                });
                let resolved = globals.get(&name).copied();
                let definition = if symbol.is_weak_def() { resolved.or(own) } else { own.or(resolved) };
                let definition = definition.or_else(|| {
                    let common = synthetic.common?;
                    let (_, offset, _, _) = synthetic.common_layout.iter().find(|(n, ..)| *n == name)?;
                    Some(Def::Common { addr: outputs[common.index()].addr + offset })
                });
                let Some(definition) = definition else {
                    continue;
                };
                if matches!(definition, Def::Absolute { .. }) {
                    continue;
                }
                let target = bald_macho_reloc_target::final_addr(outputs, placements, objects, definition);
                let next = outputs[place.out_sec.index()].addr + place.offset + r.r_address as u64 + 4;
                if i32::try_from(i128::from(target) - i128::from(next)).is_ok() {
                    continue;
                }
                if seen.insert((name, owner)) {
                    slots.names.push(name);
                    slots.defs.push(own.filter(|_| !symbol.is_weak_def()));
                    slots.owners.push(owner);
                }
            }
        }
    }
    slots.names.len() - initial
}
