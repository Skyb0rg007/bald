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
    fold_impl::<false>(objects, separate, None)
}

/// Explicit input renames also change the namespace used for sharing literals.
pub fn fold_literals_routed<'a>(
    objects: &'a [MachoObject<'_>],
    separate: bool,
    routing: &'a bald_macho_section_renames::Routing<'_>,
) -> Folds {
    if routing.active() {
        fold_impl::<true>(objects, separate, Some(routing))
    } else {
        fold_impl::<false>(objects, separate, None)
    }
}

fn fold_impl<'a, const ROUTED: bool>(
    objects: &'a [MachoObject<'_>],
    separate: bool,
    routing: Option<&'a bald_macho_section_renames::Routing<'_>>,
) -> Folds {
    let mut namespaces: FxHashMap<(&str, &str), FxHashMap<&[u8], AtomId>> = FxHashMap::default();
    // Links usually put every string in one namespace. Size its table for
    // all of them up front instead of rehashing it as it grows.
    let strings: usize = (objects.iter().flat_map(|object| &object.sections))
        .filter(|section| section.sect_type() == 0x2 && section.size != 0)
        .count();
    let mut folds = Folds::default();
    let mut cfstrings = false;
    for (oi, obj) in objects.iter().enumerate() {
        let mut start = 0;
        while let Some(section) = obj.sections.get(start) {
            cfstrings |= section.sectname == "__cfstring";
            if section.sect_type() != 0x2 || section.size == 0 {
                start += 1;
                continue;
            }
            let names = literal_names(&section.segname, &section.sectname, separate);
            let names = if ROUTED { routing.unwrap().input(names.0, names.1) } else { names };
            let seen = namespaces
                .entry(names)
                .or_insert_with(|| FxHashMap::with_capacity_and_hasher(strings, Default::default()));
            // All atoms of an original section are adjacent and keep its
            // names and type. Select the namespace once, then consume the run
            // directly rather than scanning it once to find its boundary.
            start += fold_run(obj, oi, start, seen, &mut folds);
        }
    }
    if cfstrings {
        fold_cfstrings(objects, &mut folds);
    }
    folds
}

// Keep the two mutable maps disjoint for the inner loop's optimizer, and
// avoid repeating namespace dispatch for every short string.
#[inline(never)]
fn fold_run<'a>(
    object: &'a MachoObject<'_>,
    oi: usize,
    start: usize,
    seen: &mut FxHashMap<&'a [u8], AtomId>,
    folds: &mut Folds,
) -> usize {
    let sections: &[MachoSection] = &object.sections[start..];
    let input = sections[0].input_section;
    for (index, section) in sections.iter().enumerate() {
        if section.input_section != input {
            return index;
        }
        if section.size == 0 {
            continue;
        }
        let bytes = &object.data[section.offset as usize..section.offset as usize + section.size as usize];
        let atom = AtomId::from_indices_unchecked(oi, start + index);
        match seen.entry(bytes) {
            Entry::Occupied(entry) => {
                folds.insert(atom, *entry.get());
            }
            Entry::Vacant(entry) => {
                entry.insert(atom);
            }
        }
    }
    sections.len()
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
