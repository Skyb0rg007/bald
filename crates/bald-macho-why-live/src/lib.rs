//! `-why_live`: for each named symbol dead stripping kept, the chain of
//! references from a root that kept it, one indented line per step, as
//! Apple `ld` prints it.

use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use bald_macho_live_state::LiveSections;

/// The report for `wanted`, given liveness that recorded parents. A name
/// nothing defines, or whose definition is dead, reports nothing.
pub fn report(objects: &[MachoObject], live: &LiveSections, wanted: &[String]) -> String {
    let mut text = String::new();
    // A chain cannot be longer than there are atoms; the bound guards
    // against a cycle in a malformed parent table.
    let atoms: usize = objects.iter().map(|object| object.sections.len()).sum();
    // Each `-why_live` value is a glob, as in LLD's `SymbolPatterns`; every
    // live symbol it matches is reported once, in pattern then input order.
    let mut reported = std::collections::HashSet::new();
    for pattern in wanted {
        for (mut atom, name) in definitions(objects, live, pattern.as_bytes()) {
            if !reported.insert(name) {
                continue;
            }
            let mut depth = 0;
            loop {
                let object = &objects[atom.object().index()];
                let label = atom_name(object, atom).unwrap_or(name);
                text.push_str(&format!(
                    "{:indent$}{} from {}\n",
                    "",
                    String::from_utf8_lossy(label),
                    display_path(&object.name),
                    indent = depth * 2
                ));
                depth += 1;
                match live.parent(atom) {
                    Some(parent) if depth <= atoms => atom = parent,
                    _ => break,
                }
            }
        }
    }
    text
}

/// The live atoms of the external symbols `pattern` matches, with their names.
fn definitions<'a>(objects: &'a [MachoObject], live: &LiveSections, pattern: &[u8]) -> Vec<(AtomId, &'a [u8])> {
    let mut found = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        for (index, symbol) in object.symbols.iter().enumerate() {
            let defined = !symbol.is_stab() && symbol.is_ext() && symbol.is_defined_sect();
            let name = object.sym_name(symbol);
            if !defined || !(name == pattern || bald_symbol_pattern::matches_glob_bytes(pattern, name)) {
                continue;
            }
            let atom = AtomId::from_indices_unchecked(object_index, object.sym_sect[index].index());
            if live.get(atom).unwrap_or(false) {
                found.push((atom, name));
            }
        }
    }
    found
}

/// The name an atom is known by: its first external symbol, else its first
/// named one.
fn atom_name<'a>(object: &'a MachoObject, atom: AtomId) -> Option<&'a [u8]> {
    let in_atom = |index: &usize| {
        let symbol = &object.symbols[*index];
        !symbol.is_stab()
            && symbol.is_defined_sect()
            && object.sym_sect[*index].index() == atom.section().index()
            && !object.sym_name(symbol).is_empty()
    };
    let indices = || (0..object.symbols.len()).filter(in_atom);
    indices()
        .find(|&index| object.symbols[index].is_ext())
        .or_else(|| indices().next())
        .map(|index| object.sym_name(&object.symbols[index]))
}

/// A plain file's absolute path, as Apple `ld` prints it; an archive member
/// as Bald names it.
fn display_path(name: &str) -> String {
    std::fs::canonicalize(name).map_or_else(|_| name.to_string(), |path| path.display().to_string())
}
