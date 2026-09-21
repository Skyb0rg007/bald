use bald_macho::{MH_SUBSECTIONS_VIA_SYMBOLS, RelocationInfo};
use bald_macho_atoms::splittable;
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::{NameId, ObjectNames};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_macho_icf_types::{Candidates, RefinementTarget, hash, hash_bytes};
#[derive(Clone, Copy)]
enum Target {
    /// An undefined external: the name is the identity, since two objects
    /// referring to the same name will resolve to the same definition.
    Name(NameId),
    /// Something defined in this object: (section, offset into it). Whether
    /// two of these match depends on whether the sections turn out to be
    /// equivalent, which is what the fixpoint decides.
    Local(InputSectionId, u64),
}

fn target_of(
    obj: &MachoObject,
    oi: ObjectId,
    object_names: &ObjectNames,
    r: &RelocationInfo,
) -> Option<Target> {
    if !r.is_extern() {
        // A section-based relocation names a 1-based section of this object;
        // the addend sits in the field, which the byte comparison covers.
        let section_id = InputSectionId::from_macho_ordinal(r.symbolnum())?;
        return Some(Target::Local(section_id, 0));
    }
    let symbol_id = SymbolId::from_raw(r.symbolnum());
    let sym = obj.symbols.get(symbol_id.index())?;
    if sym.is_defined_sect() {
        let section = *obj.sym_sect.get(symbol_id.index())?;
        let sec = obj.sections.get(section.index())?;
        Some(Target::Local(section, sym.n_value.saturating_sub(sec.addr)))
    } else {
        Some(Target::Name(
            object_names.get(InputSymbolId::new(oi, symbol_id)),
        ))
    }
}

/// Everything about an atom that does not depend on what its relocations
/// resolve to: size, bytes, and the shape of the relocation list.
fn shape(obj: &MachoObject, sec: &MachoSection, targets: &[RefinementTarget]) -> u64 {
    let mut h = hash(0x517c_c1b7_2722_0a95, sec.size);
    h = hash_bytes(h, obj.section_bytes(sec));
    h = hash(h, sec.relocs.len() as u64);
    for (r, target) in sec.relocs.iter().zip(targets) {
        h = hash(h, r.r_address as u64);
        h = hash(h, r.r_type() as u64);
        h = hash(h, r.length() as u64);
        h = hash(h, r.pcrel() as u64);
        h = hash(h, r.is_extern() as u64);
        if let RefinementTarget::Name(n) = target {
            h = hash(h, n.index() as u64);
        }
    }
    h
}
pub fn build(objects: &[MachoObject], object_names: &ObjectNames) -> Option<Candidates> {
    // Candidates: code atoms out of objects that allowed splitting.
    let mut atoms: Vec<AtomId> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        if obj.flags & MH_SUBSECTIONS_VIA_SYMBOLS == 0 {
            continue;
        }
        for (si, sec) in obj.sections.iter().enumerate() {
            if splittable(sec) {
                atoms.push(AtomId::from_indices_unchecked(oi, si));
            }
        }
    }
    if atoms.len() < 2 {
        return None;
    }

    // Resolve relocation identities once. Refinement then visits dense class
    // arrays, as on ELF, without rehashing names or probing an atom map.
    let ids: FxHashMap<AtomId, usize> = atoms
        .iter()
        .copied()
        .enumerate()
        .map(|(id, atom)| (atom, id))
        .collect();
    let prepared: Vec<_> = atoms
        .par_iter()
        .map(|&atom| {
            let object = &objects[atom.object().index()];
            let section = &object.sections[atom.section().index()];
            let targets: Vec<_> = section
                .relocs
                .iter()
                .map(|relocation| {
                    match target_of(object, atom.object(), object_names, relocation) {
                        Some(Target::Name(name)) => RefinementTarget::Name(name),
                        Some(Target::Local(section, offset)) => {
                            match ids.get(&AtomId::new(atom.object(), section)) {
                                Some(&id) => RefinementTarget::Candidate(id, offset),
                                None => RefinementTarget::Local(section, offset),
                            }
                        }
                        None => RefinementTarget::Missing,
                    }
                })
                .collect();
            let seed = targets
                .iter()
                .fold(shape(object, section, &targets), |h, t| {
                    hash(
                        h,
                        match *t {
                            RefinementTarget::Candidate(_, offset) => hash(1, offset),
                            RefinementTarget::Local(section, offset) => hash(
                                hash(
                                    hash(2, atom.object().index() as u64),
                                    section.index() as u64,
                                ),
                                offset,
                            ),
                            RefinementTarget::Name(name) => hash(3, name.index() as u64),
                            RefinementTarget::Missing => 4,
                        },
                    )
                });
            (seed, targets)
        })
        .collect();
    drop(ids);
    Some(Candidates { atoms, prepared })
}
