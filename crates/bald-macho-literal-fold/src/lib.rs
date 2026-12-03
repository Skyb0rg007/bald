use bald_binary_read::endian::{ByteOrder, Le};
use bald_macho_atoms::Folds;
use bald_macho_ids::AtomId;
use bald_macho_input::{MachoObject, MachoSection};
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;

/// Identical C string fragments collapse within their output section.
///
/// `split_atoms` cuts at NUL boundaries. A symbol inside a string still
/// denotes a byte of that whole fragment, rather than a separate suffix.
/// Folding is independent of code ICF: S_CSTRING_LITERALS permits sharing.
pub fn fold_literals(objects: &[MachoObject<'_>]) -> Folds {
    fold_literals_with_names(objects, true)
}

/// Output literal namespace used by ld64's default and explicit separate mode.
pub fn literal_names<'a>(segment: &'a str, section: &'a str, separate: bool) -> (&'a str, &'a str) {
    if !separate && section != "__objc_methname" { ("__TEXT", "__cstring") } else { (segment, section) }
}

/// Fold within the namespace which the final output section will use.
fn fold_literals_with_names(objects: &[MachoObject<'_>], separate: bool) -> Folds {
    fold_impl::<false>(objects, separate, None, None)
}

/// Explicit input renames also change the namespace used for sharing literals.
///
/// With `candidates`, per object, only those atoms may fold: the others
/// are known to have bytes no other atom has.
pub fn fold_literals_routed<'a>(
    objects: &'a [MachoObject<'_>],
    separate: bool,
    routing: &'a bald_macho_section_renames::Routing<'_>,
    candidates: Option<&[Vec<u32>]>,
) -> Folds {
    if routing.active() {
        fold_impl::<true>(objects, separate, Some(routing), candidates)
    } else {
        fold_impl::<false>(objects, separate, None, candidates)
    }
}

fn fold_impl<'a, const ROUTED: bool>(
    objects: &'a [MachoObject<'_>],
    separate: bool,
    routing: Option<&'a bald_macho_section_renames::Routing<'_>>,
    candidates: Option<&[Vec<u32>]>,
) -> Folds {
    use rayon::prelude::*;
    use std::hash::{Hash as _, Hasher as _};
    // Each C string atom by the hash of its output namespace and bytes, in
    // parallel. Sorted by hash then position, each group of equal bytes
    // keeps its first atom, which a serial pass in object order would.
    let mut keyed: Vec<(u64, u32, u32)> = (objects.par_iter().enumerate())
        .flat_map_iter(|(oi, obj)| {
            let all = candidates.is_none().then_some(0..obj.sections.len() as u32).into_iter().flatten();
            let some = candidates.and_then(|candidates| candidates.get(oi)).into_iter().flatten().copied();
            (all.chain(some).map(|si| (si as usize, &obj.sections[si as usize])))
                .filter(|(_, section)| section.sect_type() == 0x2 && section.size != 0)
                .map(move |(si, section)| {
                    let mut hasher = rustc_hash::FxHasher::default();
                    namespace::<ROUTED>(section, separate, routing).hash(&mut hasher);
                    bytes(obj, section).hash(&mut hasher);
                    (hasher.finish(), oi as u32, si as u32)
                })
        })
        .collect();
    keyed.par_sort_unstable();
    let atom = |(_, oi, si): (u64, u32, u32)| AtomId::from_indices_unchecked(oi as usize, si as usize);
    let content = |(_, oi, si): (u64, u32, u32)| {
        let obj = &objects[oi as usize];
        let section = &obj.sections[si as usize];
        (namespace::<ROUTED>(section, separate, routing), bytes(obj, section))
    };
    let groups: Vec<&[(u64, u32, u32)]> = keyed.chunk_by(|a, b| a.0 == b.0).filter(|group| group.len() > 1).collect();
    let pairs: Vec<(AtomId, AtomId)> = (groups.par_iter())
        .flat_map_iter(|group| {
            // Usually one distinct string; a collision adds another.
            let mut kept: Vec<(u64, u32, u32)> = Vec::new();
            let mut pairs = Vec::new();
            for &key in *group {
                match kept.iter().find(|&&other| content(other) == content(key)) {
                    Some(&other) => pairs.push((atom(key), atom(other))),
                    None => kept.push(key),
                }
            }
            pairs
        })
        .collect();
    let mut folds = Folds::with_capacity_and_hasher(pairs.len(), Default::default());
    folds.extend(pairs);
    if objects.par_iter().any(|object| object.sections.iter().any(|section| section.sectname == "__cfstring")) {
        fold_cfstrings(objects, &mut folds);
    }
    folds
}

fn namespace<'a, const ROUTED: bool>(
    section: &'a MachoSection,
    separate: bool,
    routing: Option<&'a bald_macho_section_renames::Routing<'_>>,
) -> (&'a str, &'a str) {
    let names = literal_names(&section.segname, &section.sectname, separate);
    if ROUTED { routing.unwrap().input(names.0, names.1) } else { names }
}

fn bytes<'a>(object: &'a MachoObject<'_>, section: &MachoSection) -> &'a [u8] {
    &object.data[section.offset as usize..section.offset as usize + section.size as usize]
}

#[derive(Hash, Eq, PartialEq)]
enum Target<'a> {
    Name(&'a [u8], u64),
    Atom(AtomId, u64),
}

/// Constant CFString descriptors are unique by class, flags, contents and
/// length. Canonical C-string targets have already folded before this pass.
fn fold_cfstrings(objects: &[MachoObject<'_>], folds: &mut Folds) {
    let mut seen = FxHashMap::default();
    for (oi, object) in objects.iter().enumerate() {
        for (si, section) in
            object.sections.iter().enumerate().filter(|(_, s)| s.sectname == "__cfstring" && s.size == 32)
        {
            let mut bytes = object.section_bytes(section).to_vec();
            let mut targets = Vec::new();
            let mut valid = true;
            for r in &section.relocs {
                let field = r.r_address as usize;
                if r.r_type() != 0 || r.field_width() != 8 || r.pcrel() || !matches!(field, 0 | 16) {
                    valid = false;
                    break;
                }
                let addend = Le::get_at::<u64>(&bytes, field);
                let target = if r.is_extern() {
                    let symbol = &object.symbols[r.symbolnum() as usize];
                    if symbol.is_defined_sect() && !symbol.is_ext() {
                        let atom_index = object.sym_sect[r.symbolnum() as usize].index();
                        let atom = AtomId::from_indices_unchecked(oi, atom_index);
                        Target::Atom(
                            folds.get(&atom).copied().unwrap_or(atom),
                            symbol.n_value.wrapping_add(addend).wrapping_sub(object.sections[atom_index].addr),
                        )
                    } else {
                        Target::Name(object.sym_name(symbol), addend)
                    }
                } else {
                    let Some(id) = bald_macho_ids::InputSectionId::from_macho_ordinal(r.symbolnum()) else {
                        valid = false;
                        break;
                    };
                    let atom = AtomId::from_indices_unchecked(oi, id.index());
                    Target::Atom(
                        folds.get(&atom).copied().unwrap_or(atom),
                        addend.wrapping_sub(object.sections[id.index()].addr),
                    )
                };
                bytes[field..field + 8].fill(0);
                targets.push((field, target));
            }
            if !valid {
                continue;
            }
            targets.sort_unstable_by_key(|(field, _)| *field);
            let atom = AtomId::from_indices_unchecked(oi, si);
            match seen.entry((bytes, targets)) {
                Entry::Occupied(entry) => {
                    folds.insert(atom, *entry.get());
                }
                Entry::Vacant(entry) => {
                    entry.insert(atom);
                }
            }
        }
    }
}
