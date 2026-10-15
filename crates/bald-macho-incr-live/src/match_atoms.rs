//! Matching a patch's changed atoms to what the image holds: the old atoms
//! names anchor them to, identical literals to share, and each name's
//! recorded global.

use bald_macho_core::OutSec;
use bald_macho_incr_state::{AtomState, StateView};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable};
use rustc_hash::FxHashMap;

/// Whether a section's atoms are literals another object's may be folded
/// into, so that a pinned one keeps its bytes.
pub fn literal(flags: u32) -> bool {
    matches!(flags & bald_macho_types::SECTION_TYPE, 2 | 3 | 4 | 0xe)
}

/// The old atom each changed atom goes back to because a name it defines
/// was there: in its own object's old self, or in another changed object's
/// when the compiler moved the definition between them. Those claimed are
/// marked `taken`. Literals are left to their own rules.
#[expect(clippy::too_many_arguments)]
pub fn anchor_atoms(
    objects: &[MachoObject<'static>],
    symbols_by_atom: &[Vec<Vec<usize>>],
    global_index: &dyn Fn(usize, usize) -> Option<usize>,
    live: &[Vec<bool>],
    old: &[usize],
    old_atoms: &[Vec<AtomState>],
    taken: &mut [Vec<bool>],
    state: &StateView<'_>,
    out_secs: &[OutSec],
) -> FxHashMap<(usize, usize), (usize, usize)> {
    let changed_of: FxHashMap<usize, usize> = old
        .iter()
        .enumerate()
        .map(|(changed, &index)| (index, changed))
        .collect();
    let mut by_addr: FxHashMap<u64, (usize, usize)> = FxHashMap::default();
    for (changed, atoms) in old_atoms.iter().enumerate() {
        for (index, atom) in atoms.iter().enumerate() {
            by_addr.entry(atom.addr).or_insert((changed, index));
        }
    }
    let mut anchors = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (atom_index, atom) in object.sections.iter().enumerate() {
            if !live[object_index][atom_index] || skipped(atom) || literal(atom.flags) {
                continue;
            }
            let Some(out) = (out_secs.iter()).position(|section| {
                section.segname == atom.segname && section.sectname == atom.sectname
            }) else {
                continue;
            };
            let align = 1u64 << atom.align_pow2;
            let found = (symbols_by_atom[object_index][atom_index].iter()).find_map(|&index| {
                let symbol = &object.symbols[index];
                if !symbol.is_ext() {
                    return None;
                }
                let global = state.global_at(global_index(object_index, index)?);
                let owner = *changed_of.get(&(global.definer as usize))?;
                let start = global.addr.checked_sub(symbol.n_value - atom.addr)?;
                let (changed, old_index) = *by_addr.get(&start)?;
                let old_atom = &old_atoms[changed][old_index];
                (changed == owner
                    && global.addr != 0
                    && !taken[changed][old_index]
                    && old_atom.out_sec as usize == out
                    && old_atom.slot >= atom.size
                    && old_atom.addr.is_multiple_of(align))
                .then_some((changed, old_index))
            });
            if let Some((changed, old_index)) = found {
                taken[changed][old_index] = true;
                anchors.insert((object_index, atom_index), (changed, old_index));
            }
        }
    }
    anchors
}

/// Each interned name's recorded global, by name, looked up in parallel.
pub fn resolve_names(
    names: &NameTable<'_>,
    objects: &[MachoObject<'static>],
    name_of: &dyn Fn(usize, usize) -> NameId,
    state: &StateView<'_>,
) -> Vec<Option<u32>> {
    use rayon::prelude::*;
    let mut seen = vec![false; names.len()];
    let mut unique = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        for symbol in 0..object.symbols.len() {
            let name = name_of(object_index, symbol);
            if !std::mem::replace(&mut seen[name.index()], true) {
                unique.push(name);
            }
        }
    }
    let found: Vec<(usize, Option<u32>)> = (unique.par_iter())
        .map(|&name| {
            let index = state.global_index_bytes(names.get(name));
            (
                name.index(),
                index.and_then(|index| u32::try_from(index).ok()),
            )
        })
        .collect();
    let mut resolved = vec![None; names.len()];
    for (name, index) in found {
        resolved[name] = index;
    }
    resolved
}

/// The literals of a literal section's first `used` bytes, by their bytes:
/// each C string with its NUL, or each fixed-size constant. Those bytes are
/// never rewritten: a changed literal goes elsewhere, and freed room is not
/// reused.
pub fn literal_index(
    section: &OutSec,
    used: u64,
    old_bytes: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
) -> FxHashMap<Vec<u8>, u64> {
    let mut index = FxHashMap::default();
    let Some(bytes) = old_bytes(section.addr, used as usize) else {
        return index;
    };
    let mut add = |at: usize, literal: &[u8]| {
        index
            .entry(literal.to_vec())
            .or_insert(section.addr + at as u64);
    };
    match section.flags & bald_macho_types::SECTION_TYPE {
        2 => {
            let mut at = 0;
            for string in bytes.split_inclusive(|&byte| byte == 0) {
                if string.ends_with(&[0]) {
                    add(at, string);
                }
                at += string.len();
            }
        }
        kind => {
            let width = match kind {
                3 => 4,
                4 => 8,
                _ => 16,
            };
            for (chunk, literal) in bytes.chunks_exact(width).enumerate() {
                add(chunk * width, literal);
            }
        }
    }
    index
}

/// Sections a link never places: they feed the linker's own tables.
pub fn skipped(section: &bald_macho_input::MachoSection) -> bool {
    matches!(section.segname.as_str(), "__LD" | "__DWARF" | "__LLVM")
        || section.sectname == "__compact_unwind"
        || section.is_addrsig()
}

/// What [`claim_old_selves`] reads of one changed object.
pub struct ClaimInputs<'a> {
    pub object: &'a MachoObject<'static>,
    pub object_index: usize,
    pub out_secs: &'a [OutSec],
    pub live: &'a [bool],
    pub keys: &'a [u64],
    pub anchors: &'a FxHashMap<(usize, usize), (usize, usize)>,
    /// The object's old atoms by key; content keys may repeat.
    pub by_key: &'a FxHashMap<u64, Vec<usize>>,
    pub old_atoms: &'a [Vec<AtomState>],
    pub old_bytes: &'a dyn Fn(u64, usize) -> Option<Vec<u8>>,
}

/// Each live atom's old self, claimed before any atom takes a free slot:
/// the atom where a name it defines was, else one with its key that it
/// fits. A literal may be shared with other objects': it is reused only
/// unchanged, and else left as it is. Claimed old atoms are marked `taken`.
pub fn claim_old_selves(
    inputs: ClaimInputs<'_>,
    taken: &mut [Vec<bool>],
) -> Vec<Option<(usize, usize)>> {
    let ClaimInputs {
        object,
        object_index,
        out_secs,
        live,
        keys,
        anchors,
        by_key,
        old_atoms,
        old_bytes,
    } = inputs;
    let mut claims = vec![None; object.sections.len()];
    for (atom_index, atom) in object.sections.iter().enumerate() {
        let out = (out_secs.iter()).position(|section| {
            section.segname == atom.segname && section.sectname == atom.sectname
        });
        let (Some(out), true) = (out, live[atom_index] && !skipped(atom)) else {
            continue;
        };
        let (size, align) = (atom.size, 1u64 << atom.align_pow2);
        let claim = anchors
            .get(&(object_index, atom_index))
            .copied()
            .or_else(|| {
                (by_key.get(&keys[atom_index]).into_iter().flatten())
                    .map(|&index| (object_index, index))
                    .find(|&(changed, index)| {
                        let old_atom = &old_atoms[changed][index];
                        !taken[changed][index]
                            && old_atom.out_sec as usize == out
                            && old_atom.slot >= size
                            && old_atom.addr.is_multiple_of(align)
                            && (!literal(atom.flags)
                                || old_bytes(old_atom.addr, size as usize).as_deref()
                                    == Some(object.section_bytes(atom)))
                    })
            });
        if let Some((changed, index)) = claim {
            taken[changed][index] = true;
            claims[atom_index] = claim;
        }
    }
    claims
}
