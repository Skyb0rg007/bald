use bald_macho_atoms::{IcfMode, splittable};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::ObjectNames;
use bald_macho_types::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_POINTER_TO_GOT, CPU_TYPE_ARM64, CPU_TYPE_X86_64,
    MH_SUBSECTIONS_VIA_SYMBOLS, N_WEAK_REF, RelocationInfo, X86_64_RELOC_GOT,
};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

use bald_macho_icf_types::{Candidates, RefinementTarget, hash, hash_bytes};

mod addrsig;
mod retained;
mod unwind;

#[derive(Clone, Copy)]
pub(crate) struct Bindings<'a> {
    names: &'a ObjectNames,
    flat_namespace: bool,
}

/// What `r` points at. Undefined and weak externals bind by name; a weak
/// definition in this object may be overridden elsewhere. Absolute symbols
/// and ARM64 explicit addends are values. Other targets retain their local
/// (section, offset) identity, a candidate's if `ids` numbers it. Flat lookup
/// also binds public strong definitions by name, so dyld may interpose them.
pub(crate) fn target_of(
    obj: &MachoObject,
    oi: ObjectId,
    bindings: Bindings<'_>,
    ids: &[u32],
    r: &RelocationInfo,
    source: Option<&MachoSection>,
) -> Option<RefinementTarget> {
    if obj.cputype == CPU_TYPE_ARM64 && r.r_type() == ARM64_RELOC_ADDEND {
        return Some(RefinementTarget::Constant(r.arm64_addend() as u64));
    }
    let local = |section: InputSectionId, offset| match ids
        .get(section.index())
        .filter(|&&id| id != u32::MAX)
    {
        Some(&id) => RefinementTarget::Candidate(id as usize, offset),
        None => RefinementTarget::Local(section, offset),
    };
    if !r.is_extern() {
        // Fields compare byte-for-byte, but x86's local PC-relative field
        // includes its input place. Retain the rebasing correction too:
        // equal displacements at different places can name different data.
        let section_id = InputSectionId::from_macho_ordinal(r.symbolnum())?;
        let correction = if obj.cputype == CPU_TYPE_X86_64 {
            let place = if r.pcrel() {
                source?.addr.wrapping_add(r.r_address as u32 as u64)
            } else {
                0
            };
            place.wrapping_sub(obj.sections.get(section_id.index())?.addr)
        } else {
            0
        };
        return Some(local(section_id, correction));
    }
    let symbol_id = SymbolId::from_raw(r.symbolnum());
    let sym = obj.symbols.get(symbol_id.index())?;
    // These expressions expose the GOT slot itself. Its pointee's atom
    // identity cannot distinguish two slots holding aliases of one address.
    if (obj.cputype == CPU_TYPE_X86_64 && r.r_type() == X86_64_RELOC_GOT)
        || (obj.cputype == CPU_TYPE_ARM64 && r.r_type() == ARM64_RELOC_POINTER_TO_GOT)
    {
        let symbol = InputSymbolId::new(oi, symbol_id);
        return Some(if sym.is_defined_sect() && !sym.is_ext() {
            RefinementTarget::Slot(symbol)
        } else {
            RefinementTarget::Name(bindings.names.get(symbol))
        });
    }
    if sym.is_absolute() {
        return Some(RefinementTarget::Constant(sym.n_value));
    }
    if sym.is_ext() && (sym.is_weak_def() || bindings.flat_namespace && !sym.is_private_ext()) {
        return Some(RefinementTarget::Name(
            bindings.names.get(InputSymbolId::new(oi, symbol_id)),
        ));
    }
    if sym.is_defined_sect() {
        let section = *obj.sym_sect.get(symbol_id.index())?;
        let sec = obj.sections.get(section.index())?;
        Some(local(section, sym.n_value.saturating_sub(sec.addr)))
    } else {
        Some(RefinementTarget::Name(
            bindings.names.get(InputSymbolId::new(oi, symbol_id)),
        ))
    }
}

/// Per atom: named, and by nothing another image can see. ld64 folds
/// local and hidden functions and auto-hidden weak definitions, and keeps
/// an exported function's address its own.
fn unobservable_atoms(obj: &MachoObject) -> Vec<bool> {
    // 0: unnamed, 1: named privately, 2: exported.
    let mut state = vec![0u8; obj.sections.len()];
    for (index, symbol) in obj.symbols.iter().enumerate() {
        if symbol.is_stab() || !symbol.is_defined_sect() {
            continue;
        }
        let Some(atom) = obj.sym_sect.get(index).map(|atom| atom.index()) else {
            continue;
        };
        let Some(slot) = state.get_mut(atom) else {
            continue;
        };
        let auto_hidden = symbol.is_weak_def() && symbol.n_desc & N_WEAK_REF != 0;
        let exported = symbol.is_ext() && !symbol.is_private_ext() && !auto_hidden;
        // Assembler-local labels (`ltmp0`, `l_...`) name nothing.
        let label = !symbol.is_ext() && obj.sym_name(symbol).starts_with(b"l");
        if exported {
            *slot = 2;
        } else if !label {
            *slot = (*slot).max(1);
        }
    }
    state.into_iter().map(|state| state == 1).collect()
}

/// Everything about an atom that does not depend on what its relocations
/// resolve to: size, bytes, and the shape of the relocation list.
fn shape(obj: &MachoObject, sec: &MachoSection, targets: &[RefinementTarget]) -> u64 {
    let mut h = hash(0x517c_c1b7_2722_0a95, sec.size);
    h = hash_bytes(h, obj.section_bytes(sec));
    h = hash(h, sec.relocs.len() as u64);
    for (r, target) in sec.relocs.iter().zip(targets) {
        // The high byte carries every relocation-shape bit; the low
        // 24 bits name its target, which is compared separately.
        h = hash(
            h,
            u64::from(r.r_info & 0xff00_0000) | ((r.r_address as u32 as u64) << 32),
        );
        if let RefinementTarget::Name(n) = target {
            h = hash(h, n.index() as u64);
        }
    }
    h
}

/// Which code atoms `mode` may fold. `All` folds any. `Deduplicate` folds
/// what ld64's deduplication folds: atoms no exported symbol names. `Safe`
/// folds, in an object with a `-faddrsig` table, the atoms whose addresses
/// no table marks significant, as ld64.lld does; in one without, what
/// deduplication folds.
pub fn build(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    mode: IcfMode,
    flat_namespace: bool,
) -> Option<Candidates> {
    build_reusing(objects, object_names, mode, flat_namespace, None)
}

pub fn build_reusing(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    mode: IcfMode,
    flat_namespace: bool,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Option<Candidates> {
    let bindings = Bindings {
        names: object_names,
        flat_namespace,
    };
    let significant =
        (mode == IcfMode::Safe).then(|| addrsig::significant_names(objects, object_names));
    // Candidates: code atoms out of objects that allowed splitting, each
    // object's found in parallel and concatenated in object order.
    let per_object: Vec<Vec<usize>> = (objects.par_iter().enumerate())
        .map(|(oi, obj)| {
            if obj.flags & MH_SUBSECTIONS_VIA_SYMBOLS == 0 {
                return Vec::new();
            }
            let foldable = (mode != IcfMode::All).then(|| {
                let oi = ObjectId::from_usize_unchecked(oi);
                (significant.as_ref())
                    .and_then(|names| addrsig::insignificant_atoms(obj, oi, object_names, names))
                    .unwrap_or_else(|| unobservable_atoms(obj))
            });
            (obj.sections.iter().enumerate())
                .filter(|&(si, sec)| {
                    splittable(sec) && foldable.as_ref().is_none_or(|atoms| atoms[si])
                })
                .map(|(si, _)| si)
                .collect()
        })
        .collect();
    if per_object.iter().map(Vec::len).sum::<usize>() < 2 {
        return None;
    }
    // Each candidate's dense id, by object and atom: a table per object
    // instead of a map probed for every relocation.
    let mut first_id = Vec::with_capacity(objects.len());
    let mut total = 0usize;
    for sections in &per_object {
        first_id.push(total);
        total += sections.len();
    }
    if total < 2 {
        return None;
    }
    let atoms: Vec<AtomId> = (per_object.iter().enumerate())
        .flat_map(|(oi, sections)| {
            sections
                .iter()
                .map(move |&si| AtomId::from_indices_unchecked(oi, si))
        })
        .collect();
    let ids: Vec<Vec<u32>> = (per_object.par_iter().enumerate())
        .map(|(oi, sections)| {
            let mut ids = vec![u32::MAX; objects[oi].sections.len()];
            for (index, &si) in sections.iter().enumerate() {
                ids[si] = (first_id[oi] + index) as u32;
            }
            ids
        })
        .collect();

    let metadata: Vec<_> = objects
        .iter()
        .map(|object| {
            let mut present = false;
            let mut exceptions = false;
            for section in object
                .sections
                .iter()
                .filter(|section| section.sectname == "__compact_unwind")
            {
                present = true;
                exceptions |= section
                    .relocs
                    .iter()
                    .any(|r| matches!(r.r_address % 32, 16 | 24));
            }
            (present, exceptions)
        })
        .collect();
    let has_metadata = metadata.iter().any(|&(present, _)| present);
    // Resolve relocation identities once. Refinement then visits dense class
    // arrays, as on ELF, without rehashing names or probing an atom map.
    let mut prepared: Vec<_> = atoms
        .par_iter()
        .map(|&atom| {
            let object = &objects[atom.object().index()];
            let section = &object.sections[atom.section().index()];
            let mut targets = Vec::with_capacity(
                section.relocs.len() + usize::from(metadata[atom.object().index()].1),
            );
            targets.extend(section.relocs.iter().map(|relocation| {
                let ids = &ids[atom.object().index()];
                let target = target_of(
                    object,
                    atom.object(),
                    bindings,
                    ids,
                    relocation,
                    Some(section),
                );
                target.unwrap_or(RefinementTarget::Missing)
            }));
            let seed = retained::seed(reuse, object, section, atom.object(), &targets, || {
                let shape = shape(object, section, &targets);
                targets.iter().fold(shape, |h, t| {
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
                            RefinementTarget::Slot(id) => hash(
                                hash(6, id.object().index() as u64),
                                id.symbol().index() as u64,
                            ),
                            RefinementTarget::Constant(value) => hash(5, value),
                            RefinementTarget::Metadata(_) => unreachable!(),
                            RefinementTarget::Missing => 4,
                        },
                    )
                })
            });
            (seed, targets)
        })
        .collect();
    // A unique code hash cannot fold. Hash collisions only add work:
    // the final partition still compares code and metadata exactly.
    let unwind = if has_metadata {
        let mut seen = FxHashSet::default();
        let mut shared = FxHashSet::default();
        let uniform = prepared.windows(2).all(|pair| pair[0].0 == pair[1].0);
        if !uniform {
            for &(seed, _) in &prepared {
                if !seen.insert(seed) {
                    shared.insert(seed);
                }
            }
            // Metadata can only split code classes. With no repeated code
            // hash, neither unwind scanning nor exact partitioning can fold.
            if shared.is_empty() {
                return None;
            }
        }
        let unwind: Vec<_> = objects
            .par_iter()
            .enumerate()
            .map(|(oi, object)| {
                if uniform
                    || per_object[oi]
                        .iter()
                        .all(|&si| shared.contains(&prepared[ids[oi][si] as usize].0))
                {
                    return unwind::scan(
                        object,
                        &per_object[oi],
                        ObjectId::from_usize_unchecked(oi),
                        bindings,
                        &ids[oi],
                        false,
                    );
                }
                let code: Vec<_> = per_object[oi]
                    .iter()
                    .copied()
                    .filter(|&si| shared.contains(&prepared[ids[oi][si] as usize].0))
                    .collect();
                unwind::scan(
                    object,
                    &code,
                    ObjectId::from_usize_unchecked(oi),
                    bindings,
                    &ids[oi],
                    true,
                )
            })
            .collect();
        let has_plain = unwind.iter().any(|object| !object.plain.is_empty());
        prepared
            .par_iter_mut()
            .enumerate()
            .for_each(|(index, (seed, targets))| {
                let atom = atoms[index];
                let object = &objects[atom.object().index()];
                let metadata = &unwind[atom.object().index()];
                if has_plain {
                    for &[offset, encoding] in metadata.plain(atom.section().index()) {
                        *seed = hash(*seed, hash(hash(0x0050_4c41_494e, offset), encoding));
                    }
                }
                let all = metadata.exceptions.as_slice();
                if all.is_empty() {
                    return;
                }
                let local = index - first_id[atom.object().index()];
                let (from, count) = if all
                    .get(local)
                    .is_some_and(|record| record.function == atom.section().index())
                    && (local == 0 || all[local - 1].function != atom.section().index())
                    && all
                        .get(local + 1)
                        .is_none_or(|record| record.function != atom.section().index())
                {
                    (local, 1)
                } else {
                    let from =
                        all.partition_point(|record| record.function < atom.section().index());
                    let count = all[from..]
                        .partition_point(|record| record.function == atom.section().index());
                    (from, count)
                };
                let records = &all[from..from + count];
                let extra: usize = records
                    .iter()
                    .map(|record| unwind::target_count(object, record))
                    .sum();
                targets.reserve(extra);
                let old_len = targets.len();
                for (i, record) in records.iter().enumerate() {
                    unwind::append(
                        object,
                        atom.object(),
                        bindings,
                        &ids[atom.object().index()],
                        record,
                        (from + i) as u32,
                        targets,
                    );
                }
                *seed = targets[old_len..].iter().fold(*seed, |h, t| {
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
                            RefinementTarget::Slot(id) => hash(
                                hash(6, id.object().index() as u64),
                                id.symbol().index() as u64,
                            ),
                            RefinementTarget::Constant(value) => hash(5, value),
                            RefinementTarget::Metadata(index) => all[index as usize].shape(object),
                            RefinementTarget::Missing => 4,
                        },
                    )
                });
            });
        unwind
    } else {
        Vec::new()
    };
    Some(Candidates {
        atoms,
        prepared,
        unwind,
    })
}
