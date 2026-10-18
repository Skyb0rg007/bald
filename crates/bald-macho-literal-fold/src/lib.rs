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
    // Objective-C names, for example, must stay in their metadata section.
    let mut namespaces: FxHashMap<(&str, &str), FxHashMap<&[u8], AtomId>> = FxHashMap::default();
    let mut folds = Folds::default();
    for (oi, obj) in objects.iter().enumerate() {
        let mut start = 0;
        while let Some(section) = obj.sections.get(start) {
            if section.sect_type() != 0x2 || section.size == 0 {
                start += 1;
                continue;
            }
            let seen = namespaces
                .entry((&section.segname, &section.sectname))
                .or_default();
            // All atoms of an original section are adjacent and keep its
            // names and type. Select the namespace once, then consume the run
            // directly rather than scanning it once to find its boundary.
            start += fold_run(obj, oi, start, seen, &mut folds);
        }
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
        let bytes =
            &object.data[section.offset as usize..section.offset as usize + section.size as usize];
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
