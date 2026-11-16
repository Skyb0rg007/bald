//! LLD's diagnostics for symbol-ordering names with no surviving input section.
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::Placement;
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};
pub fn collect(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    (lld, dsos, placements): (bool, &[bald_dynamic::SharedObject], &[&mut [Placement]]),
    symbol_order: &[Vec<u8>],
    folded: &FxHashMap<InputSectionId, InputSectionId>,
    warn_missing: bool,
) -> Vec<InputSectionId> {
    // lld reads each name once, at its first line, warning about repeats
    // under --warn-symbol-ordering.
    let mut rank: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut names: Vec<&[u8]> = Vec::with_capacity(symbol_order.len());
    for name in symbol_order {
        if rank.contains_key(name.as_slice()) {
            if lld && warn_missing {
                diagnostics.warn(format_args!("duplicate ordered symbol: {}", String::from_utf8_lossy(name)));
            }
        } else {
            rank.insert(name, names.len());
            names.push(name);
        }
    }
    let live = |input: InputSectionId| {
        placements[input.file().index()][input.section().index()].out_sec != bald_layout_placement::DROPPED
    };
    let mut ranked: Vec<(usize, InputSectionId)> = Vec::with_capacity(names.len());
    let mut found = vec![false; names.len()];
    for (at, &name) in names.iter().enumerate() {
        if lld && resolution.lookup(name).is_some_and(|g| matches!(g.def, Definition::Common { .. })) {
            found[at] = true;
        }
        if let Some(g) = resolution.lookup(name)
            && let Definition::Section(r) = g.def
            && let Some(shndx) = files[r.file.index()].sym_real_section(r.sym.index())
        {
            let input = InputSectionId::new(r.file, shndx);
            let input = folded.get(&input).copied().unwrap_or(input);
            if !lld || live(input) {
                ranked.push((at, input));
                found[at] = true;
            }
        }
    }
    let mut discarded_locals = Vec::new();
    for (fi, obj) in files.iter().enumerate() {
        for (si, sym) in obj.symbols[..obj.first_global].iter().enumerate().skip(1) {
            if sym.st_name != 0
                && let Some(&at) = rank.get(obj.sym_name(sym))
                && let Some(shndx) = obj.sym_real_section(si)
            {
                let input = InputSectionId::from_usize_unchecked(fi, shndx.index());
                let input = folded.get(&input).copied().unwrap_or(input);
                if !lld || live(input) {
                    ranked.push((at, input));
                    found[at] = true;
                } else {
                    // A local in a discarded section is there, unplaceable.
                    discarded_locals.push((obj.name, obj.sym_name(sym)));
                    found[at] = true;
                }
            }
        }
    }
    ranked.sort_by_key(|&(at, _)| at);
    let mut seen = FxHashSet::default();
    let wanted = (ranked.into_iter()).filter_map(|(_, section)| seen.insert(section).then_some(section)).collect();
    if warn_missing {
        for (name, &found) in names.iter().zip(&found).filter(|(_, found)| !**found) {
            bald_symbol_order_warnings::warn(diagnostics, (files, dsos, placements), resolution, (name, found, lld));
        }
        for (file, name) in discarded_locals {
            diagnostics
                .warn(format_args!("{file}: unable to order discarded symbol: {}", String::from_utf8_lossy(name)));
        }
    }
    wanted
}
